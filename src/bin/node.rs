// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Standalone Alpenglow node, and generator of configs for a cluster of them.

#![expect(
    clippy::arithmetic_side_effects,
    reason = "local tool working on its own inputs"
)]

use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use alpenglow::all2all::TrivialAll2All;
use alpenglow::consensus::{Alpenglow, ConsensusMessage, EpochInfo, ValidatorEpochInfo};
use alpenglow::crypto::Hash;
use alpenglow::crypto::ax::{AxClusterTag, AxEpochRoots, AxSigner, used_keys};
use alpenglow::crypto::relay::{RelayKeys, RelayPublicKey};
use alpenglow::crypto::signature::SecretKey;
use alpenglow::disseminator::rotor::{IidQuorumSampler, StakeWeightedSampler};
use alpenglow::disseminator::{DisseminatorPacket, Rotor};
use alpenglow::network::UdpNetwork;
use alpenglow::types::{SLOTS_PER_EPOCH, Slot};
use alpenglow::{Stake, Transaction, ValidatorIndex, ValidatorInfo, logging};
use anyhow::{Context, Result, ensure};
use clap::Parser;
use fastrace::prelude::*;
use log::warn;
use rand::{RngExt as _, rng};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncBufReadExt;
use wincode::{SchemaRead, SchemaWrite};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ConfigFile {
    id: u64,
    identity_key: SecretKey,
    /// Secret seed of this node's Ax one-time keys.
    ax_seed: [u8; 32],
    /// File with the roots of all validators' Ax public keys, see [`AxRootsFile`].
    ///
    /// A relative path is relative to the directory of the config file.
    ax_roots_file: PathBuf,
    /// Write-ahead log of the Ax one-time keys this node used, created with the config.
    ///
    /// It must survive restarts: a node that loses it could sign two messages with one key.
    /// So the node refuses to start without it. A relative path is relative to the
    /// directory of the config file.
    ax_used_keys_file: PathBuf,
    port: u16,
    gossip: Vec<ValidatorInfo>,
}

/// Roots of the Ax public keys of all validators of a cluster, written when generating
/// configs.
///
/// NOTE: Validators are meant to commit to these roots on chain before the epoch (Section
/// 5.2 of the white paper). There is no chain here, so the config generator writes them
/// into one file, which every node trusts like its config file. The public keys themselves
/// are not in it: each node derives its own and receives the others' over the network,
/// checking each slot's keys against these roots (see `alpenglow::repair`).
#[derive(SchemaRead, SchemaWrite)]
struct AxRootsFile {
    /// Identifier of the cluster all keys are bound to.
    cluster_id: [u8; 32],
    /// Number of slots from genesis on that the keys cover.
    num_slots: u64,
    /// Root of each validator's public keys, in order of validator index.
    roots: Vec<Hash>,
}

/// Most slots `--ax-slots` accepts: about 45 days of 400 ms slots, and still few enough that
/// a slot's keys with their Merkle path fit in one packet.
const MAX_AX_SLOTS: u64 = 1 << 24;

/// Standalone Alpenglow node.
#[derive(Clone, Debug, Parser)]
#[command(version, about, long_about = None)]
struct Args {
    /// Generates configs for a cluster from a file with IPs (one per line).
    #[arg(long)]
    generate_config_files: Option<String>,
    /// Config file name to use.
    #[arg(long)]
    config_name: String,
    /// Number of slots from genesis on to generate Ax keys for, with `--generate-config-files`.
    ///
    /// Nodes cannot vote after these slots. Generating keys takes about 0.3 ms per slot and
    /// validator on one core, here for all validators and at each node's start for its own.
    /// Each node receives 336 bytes per slot from every other validator, and a Merkle path.
    #[arg(long, default_value_t = SLOTS_PER_EPOCH, value_parser = clap::value_parser!(u64).range(1..=MAX_AX_SLOTS))]
    ax_slots: u64,
}

#[tokio::main]
#[hotpath::main]
async fn main() -> Result<()> {
    // parse args & load config from file
    let args = Args::parse();
    if let Some(ip_list) = args.generate_config_files {
        create_node_configs(ip_list, args.config_name, args.ax_slots).await?;
        return Ok(());
    }
    let config_path = Path::new(&args.config_name);
    let config_string = std::fs::read_to_string(config_path).context("Config file is required")?;
    let mut config: ConfigFile = toml::from_str(&config_string).context("Can not parse config")?;
    let config_dir = config_path.parent().unwrap_or_else(|| Path::new(""));
    config.ax_roots_file = config_dir.join(&config.ax_roots_file);
    config.ax_used_keys_file = config_dir.join(&config.ax_used_keys_file);

    // enable `fastrace` tracing via OpenTelemetry export (only with `telemetry` feature)
    #[cfg(feature = "telemetry")]
    logging::enable_otel_tracing("alpenglow-main")?;

    logging::enable_logforth();

    let span_context = SpanContext::random();
    let root_span = Span::root(format!("Alpenglow node {}", config.id), span_context);

    // start the node with the provided config
    let node = create_node(config)?;
    let cancel_token = node.get_cancel_token();
    let node_task = tokio::spawn(node.run().in_span(root_span));

    // wait for shutdown signal (Ctrl + C)
    tokio::signal::ctrl_c().await?;
    warn!("shutting down node");
    cancel_token.cancel();
    node_task.await??;

    fastrace::flush();

    Ok(())
}

type Node = Alpenglow<
    TrivialAll2All<UdpNetwork<ConsensusMessage, ConsensusMessage>>,
    Rotor<
        UdpNetwork<DisseminatorPacket, DisseminatorPacket>,
        IidQuorumSampler<StakeWeightedSampler>,
    >,
    UdpNetwork<Transaction, Transaction>,
>;

fn create_node(config: ConfigFile) -> Result<Node> {
    // load the roots of all validators' Ax public keys
    let bytes = std::fs::read(&config.ax_roots_file).context("Ax roots file is required")?;
    let file: AxRootsFile =
        wincode::deserialize_exact(&bytes).context("Can not parse Ax roots file")?;
    let num_validators = config.gossip.len();
    ensure!(
        config.id < num_validators as u64,
        "Node id {} is out of range for {num_validators} validators",
        config.id
    );
    ensure!(
        file.roots.len() == num_validators,
        "Ax roots file has roots of {} validators, but the config lists {num_validators}",
        file.roots.len()
    );
    ensure!(
        (1..=MAX_AX_SLOTS).contains(&file.num_slots),
        "Ax roots file covers {} slots, not 1 to {MAX_AX_SLOTS}",
        file.num_slots
    );
    let cluster = AxClusterTag::new(&file.cluster_id);
    let num_slots = file.num_slots;
    let roots = AxEpochRoots::new(cluster, Slot::genesis(), num_slots, file.roots);
    let epoch = EpochInfo::new(config.gossip.clone()).with_ax_roots(roots);
    let own_id = ValidatorIndex::new(config.id);
    let signer =
        AxSigner::with_used_key_log(config.ax_seed, cluster, own_id, &config.ax_used_keys_file)
            .with_context(|| {
                format!(
                    "Can not open the Ax used-key log {}",
                    config.ax_used_keys_file.display()
                )
            })?;
    let signer = Arc::new(signer);

    // turn ConfigFile into an actual node
    let epoch_info = Arc::new(ValidatorEpochInfo::new(own_id, Arc::new(epoch)));
    // derive this node's own public keys; the others' arrive through repair
    let ax_keys = epoch_info.ax_keys().context("Ax roots are set above")?;
    let own_keys = Arc::new(signer.epoch_public_keys(Slot::genesis(), num_slots));
    ax_keys
        .insert(own_id, own_keys)
        .context("Ax seed does not match this node's root in the Ax roots file")?;
    let start_port = config.port;
    let network = UdpNetwork::new(start_port);
    let all2all = TrivialAll2All::new(config.gossip, network);
    let network = UdpNetwork::new(start_port + 1);
    let relay_keys = RelayKeys::new(
        own_id,
        &config.identity_key,
        epoch_info.epoch_info().validators(),
    );
    let disseminator = Rotor::new(network, epoch_info.clone(), relay_keys);
    let repair_requester_network = UdpNetwork::new(start_port + 2);
    let repair_responder_network = UdpNetwork::new(start_port + 3);
    let txs_receiver = UdpNetwork::new(start_port + 4);
    Ok(Alpenglow::new(
        signer,
        all2all,
        disseminator,
        repair_requester_network,
        repair_responder_network,
        epoch_info,
        txs_receiver,
    ))
}

async fn create_node_configs(
    socket_list_filename: String,
    config_base_filename: String,
    ax_slots: u64,
) -> Result<()> {
    // prepare ValidatorInfo for all nodes
    let mut rng = rng();
    let mut sks = Vec::new();
    let mut ports = Vec::new();
    let mut validators = Vec::new();
    let mut socket_list =
        tokio::io::BufReader::new(tokio::fs::File::open(socket_list_filename).await?).lines();
    for id in 0.. {
        let Some(line) = socket_list.next_line().await? else {
            break;
        };
        let sockaddr = line
            .parse::<SocketAddr>()
            .context("Can not parse socket list")?;
        sks.push(SecretKey::new(&mut rng));
        ports.push(sockaddr.port());
        validators.push(ValidatorInfo {
            id: ValidatorIndex::new(id),
            stake: Stake::new(1),
            pubkey: sks[id as usize].to_pk(),
            relay_key: RelayPublicKey::of(&sks[id as usize]),
            all2all_address: sockaddr,
            disseminator_address: SocketAddr::new(sockaddr.ip(), sockaddr.port() + 1),
            repair_requester_address: SocketAddr::new(sockaddr.ip(), sockaddr.port() + 2),
            repair_responder_address: SocketAddr::new(sockaddr.ip(), sockaddr.port() + 3),
        });
    }

    // generate Ax keys and write the roots of all public keys into one file
    let cluster_id: [u8; 32] = rng.random();
    let cluster = AxClusterTag::new(&cluster_id);
    let ax_seeds: Vec<[u8; 32]> = (0..sks.len()).map(|_| rng.random()).collect();
    let roots = ax_seeds
        .iter()
        .enumerate()
        .map(|(id, seed)| {
            let signer = AxSigner::new(*seed, cluster, ValidatorIndex::new(id as u64));
            signer.epoch_public_keys(Slot::genesis(), ax_slots).root()
        })
        .collect();
    let file = AxRootsFile {
        cluster_id,
        num_slots: ax_slots,
        roots,
    };
    // NOTE: Paths in configs are relative to the configs' directory, which is this one.
    let base = Path::new(&config_base_filename);
    let dir = base.parent().unwrap_or_else(|| Path::new(""));
    let base_name = base
        .file_name()
        .context("Config name has no file name")?
        .to_string_lossy();
    let ax_roots_file = format!("{base_name}_ax_roots.bin");
    let config_file = |id: u64| format!("{base_name}_{id}.toml");
    let used_keys_file = |id: u64| format!("{base_name}_{id}_ax_used_keys.log");

    // NOTE: Overwriting any of a cluster's files would leave the others unusable,
    // and losing a used-key log is unsafe, so nothing is written if any exists.
    let num_nodes = sks.len() as u64;
    let outputs = (0..num_nodes)
        .flat_map(|id| [config_file(id), used_keys_file(id)])
        .chain([ax_roots_file.clone()]);
    for output in outputs {
        let path = dir.join(output);
        ensure!(!path.try_exists()?, "{} already exists", path.display());
    }

    let bytes = wincode::serialize(&file).context("Can not serialize Ax roots")?;
    write_new_file(&dir.join(&ax_roots_file), &bytes, 0o644)?;

    // write config files, and create empty used-key logs
    for id in 0..num_nodes {
        let ax_used_keys_file = used_keys_file(id);
        used_keys::create(
            &dir.join(&ax_used_keys_file),
            cluster,
            ValidatorIndex::new(id),
        )
        .with_context(|| format!("Can not create the Ax used-key log {ax_used_keys_file}"))?;
        let conf = ConfigFile {
            id,
            port: ports[id as usize],
            identity_key: sks[id as usize].clone(),
            ax_seed: ax_seeds[id as usize],
            ax_roots_file: ax_roots_file.clone().into(),
            ax_used_keys_file: ax_used_keys_file.into(),
            gossip: validators.clone(),
        };
        let serialized = toml::to_string(&conf)?;
        // configs hold secret keys, so only their owner may read them
        write_new_file(&dir.join(config_file(id)), serialized.as_bytes(), 0o600)?;
    }
    Ok(())
}

/// Writes a file that must not exist yet, with the given Unix permissions.
fn write_new_file(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .with_context(|| format!("Can not create {}", path.display()))?;
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}
