//! **Fieldbench Live Bus & Hardware Transport Bridge (`fb-live`)**
//!
//! - Unified async [`BusTransport`] trait, cloneable [`LiveBusHandle`], and [`TransportStats`] (`transport`)
//! - Multi-producer / multi-consumer [`VirtualBus`] broadcast hub (`virtual_bus`)
//! - Paced & burst [`ReplayTransport`] + live [`ReplayController`] for any `fb-codec` trace (`replay`)
//! - Full Lawicel SLCAN Classic + CAN-FD (BRS) ASCII codec & async [`SlcanStreamBridge`] (`slcan`)
//! - Cross-platform `FBCN` CRC-16 binary [`UdpCanBridge`], [`TcpCanServer`], & [`TcpCanClient`] (`net_bridge`)
//! - Linux SocketCAN 16B/72B kernel ABI codecs & rootless sysfs discovery (`socketcan`)
//! - Pre/post [`TriggerRecorder`], ISO 11898-1 [`RollingBusLoad`], & [`LiveSession`] (`recorder`)

pub mod net_bridge;
pub mod recorder;
pub mod replay;
pub mod slcan;
pub mod socketcan;
pub mod transport;
pub mod virtual_bus;

pub use fb_core::{BusFrame, DecodedFrame, FbError, FbResult, FrameDir, TraceLog};

pub use net_bridge::{
    FBCN_CRC_LEN, FBCN_HEADER_LEN, FBCN_MAGIC, FBCN_MAX_PACKET_LEN, FBCN_MIN_PACKET_LEN,
    FBCN_VERSION, TcpCanClient, TcpCanServer, UdpCanBridge, decode_net_frame, encode_net_frame,
    read_tcp_frame, write_tcp_frame,
};
pub use recorder::{
    LiveFrameEvent, LiveSession, LiveSessionConfig, LiveSessionStats, RollingBusLoad,
    SignalComparator, TriggerCondition, TriggerRecorder, TriggerState,
};
pub use replay::{
    MAX_REPLAY_SPEED, MIN_REPLAY_SPEED, ReplayConfig, ReplayController, ReplayState,
    ReplayTransport, validate_replay_speed,
};
pub use slcan::{
    SlcanBitrate, SlcanCommand, SlcanStreamBridge, decode_slcan_frame, encode_slcan_frame,
    encode_slcan_frame_with_timestamp,
};
pub use socketcan::{
    ARPHRD_CAN, CAN_EFF_FLAG, CAN_EFF_MASK, CAN_ERR_FLAG, CAN_ERR_MASK, CAN_MTU, CAN_RTR_FLAG,
    CAN_SFF_MASK, CANFD_BRS, CANFD_ESI, CANFD_FDF, CANFD_MTU, SocketCanInterface,
    decode_can_frame_16, decode_canfd_frame_72, decode_socketcan_bytes, encode_can_frame_16,
    encode_canfd_frame_72,
};
pub use transport::{
    AtomicTransportStats, BoxFuture, BusTransport, LiveBusHandle, TransportStats, now_unix_ns,
};
pub use virtual_bus::{VirtualBus, VirtualBusConfig, VirtualBusEndpoint, VirtualBusSubscriber};
