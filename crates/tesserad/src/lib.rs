//! `tesserad` library: the config store (Raft over the quorum nodes),
//! the cluster configuration document, the local API used by `tess`, and
//! the kernel module control channel.

pub mod api;
pub mod config;
pub mod daemon;
pub mod disk;
pub mod genl;
pub mod key;
pub mod metrics;
pub mod policy_run;
pub mod proto;
pub mod s3;
pub mod store;
