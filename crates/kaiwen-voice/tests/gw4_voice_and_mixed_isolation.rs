//! GW4 Draft qualification tests: 20ms PCM16LE framing (`G11`), bounded backpressure,
//! barge-in turn fencing, `SEC-006` audio redaction, and mixed Voice + Events isolation.

use std::path::PathBuf;

use kaiwen_core::identity::{CallId, PrincipalId, TenantId};
use kaiwen_events::broker::{EventBrokerConfig, EventBrokerPort, InMemoryEventBroker};
use kaiwen_events::domain::{EventEnvelope, EventEnvelopeInput, EVENTS_PROTOCOL_VERSION};
use kaiwen_voice::domain::{
    AudioFormat, AudioFrame, VoiceError, DEFAULT_MAX_PAYLOAD_SIZE, PCM16LE_20MS_16KHZ_BYTES,
};
use kaiwen_voice::hotpath::{OutboundEnqueueOutcome, VoiceHotPathSession};
use serde_json::{Map, Value};

#[test]
fn golden_pcm16le_20ms_frame_size_and_sec006_debug_redaction() {
    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures")
        .join("gw0_golden_v1.json");
    let raw = std::fs::read_to_string(&fixture_path).expect("read golden");
    let golden: Value = serde_json::from_str(&raw).expect("parse golden");
    assert_eq!(
        golden["limits"]["pcm16le_20ms_16khz_bytes"].as_u64(),
        Some(PCM16LE_20MS_16KHZ_BYTES as u64)
    );

    // 640-byte frame succeeds; 320-byte rejected for 20ms 16kHz helper; >64KiB rejected
    let secret_pcm = vec![0xAB_u8; PCM16LE_20MS_16KHZ_BYTES];
    let frame = AudioFrame::new_pcm16le_20ms_16khz(secret_pcm, 0, 0.0, Some(0)).expect("frame");
    assert_eq!(frame.format(), AudioFormat::Pcm16Le);
    assert_eq!(frame.payload().len(), 640);

    // SEC-006: Debug representation must NEVER contain raw payload bytes
    let dbg = format!("{frame:?}");
    assert!(dbg.contains("<redacted 640 bytes>"));
    assert!(!dbg.contains("171")); // 0xAB = 171

    assert!(AudioFrame::new_pcm16le_20ms_16khz(vec![0x11; 320], 1, 20.0, None).is_err());
    assert!(matches!(
        AudioFrame::new(
            vec![0x11; DEFAULT_MAX_PAYLOAD_SIZE + 1],
            AudioFormat::Pcm16Le,
            16_000,
            1,
            2,
            40.0,
            None
        ),
        Err(VoiceError::OversizedAudioFrame { .. })
    ));
}

#[test]
fn barge_in_purges_stale_turn_frames_fences_late_frames_and_rejects_future_turns() {
    let mut sess = VoiceHotPathSession::new(
        TenantId::new("tenant-voice").expect("t"),
        CallId::new("call-1").expect("c"),
        4,
        true,
    )
    .expect("sess");

    // Enqueue 3 turn-0 frames
    for seq in 0..3_u32 {
        let f = AudioFrame::new_pcm16le_20ms_16khz(
            vec![0x22; PCM16LE_20MS_16KHZ_BYTES],
            u64::from(seq),
            f64::from(seq * 20),
            Some(0),
        )
        .expect("f");
        assert_eq!(
            sess.push_outbound(f).expect("push"),
            OutboundEnqueueOutcome::Enqueued
        );
    }

    // Future turn (turn_id=2 while active=0) MUST fail closed
    let future_f =
        AudioFrame::new_pcm16le_20ms_16khz(vec![0x33; PCM16LE_20MS_16KHZ_BYTES], 3, 60.0, Some(2))
            .expect("future");
    assert!(matches!(
        sess.push_outbound(future_f),
        Err(VoiceError::FutureTurnAudioFrame {
            active_turn_id: 0,
            frame_turn_id: 2
        })
    ));

    // Trigger barge-in -> active_turn_id advances 0 -> 1 and all 3 queued turn-0 frames are purged!
    let report = sess.trigger_barge_in().expect("barge-in");
    assert_eq!(report.previous_turn_id, 0);
    assert_eq!(report.new_turn_id, 1);
    assert_eq!(report.purged_outbound_frames, 3);
    assert_eq!(report.purged_outbound_bytes, 3 * PCM16LE_20MS_16KHZ_BYTES);
    assert_eq!(sess.metrics().outbound_queue_depth, 0);
    assert_eq!(sess.metrics().queued_bytes, 0);

    // Late-arriving turn-0 frame after barge-in is fenced (safely dropped, never played)
    let stale_f =
        AudioFrame::new_pcm16le_20ms_16khz(vec![0x44; PCM16LE_20MS_16KHZ_BYTES], 4, 80.0, Some(0))
            .expect("stale");
    assert_eq!(
        sess.push_outbound(stale_f).expect("fenced"),
        OutboundEnqueueOutcome::DroppedStaleTurn {
            stale_turn_id: Some(0),
            active_turn_id: 1
        }
    );
    assert_eq!(sess.metrics().stale_turn_frames_dropped, 1);
    assert_eq!(sess.metrics().outbound_queue_depth, 0);

    // Turn-1 frame is accepted cleanly
    let active_f =
        AudioFrame::new_pcm16le_20ms_16khz(vec![0x55; PCM16LE_20MS_16KHZ_BYTES], 5, 100.0, Some(1))
            .expect("active");
    assert_eq!(
        sess.push_outbound(active_f).expect("ok"),
        OutboundEnqueueOutcome::Enqueued
    );
    assert_eq!(sess.pop_outbound().expect("pop").turn_id(), Some(1));

    // Closing clears buffers and rejects subsequent pushes
    sess.close();
    assert_eq!(sess.metrics().queued_bytes, 0);
    let after_close =
        AudioFrame::new_pcm16le_20ms_16khz(vec![0x66; PCM16LE_20MS_16KHZ_BYTES], 6, 120.0, Some(1))
            .expect("ac");
    assert!(matches!(
        sess.push_inbound(after_close),
        Err(VoiceError::SessionClosed)
    ));
}

#[test]
fn bounded_backpressure_and_mixed_voice_events_isolation() {
    // Voice hot path operates purely in binary with bounded queue (capacity=2), zero JSON/event-bus
    let mut voice = VoiceHotPathSession::new(
        TenantId::new("tenant-mix").expect("t"),
        CallId::new("call-mix").expect("c"),
        2,
        true,
    )
    .expect("voice");

    let broker = InMemoryEventBroker::new(EventBrokerConfig::default(), None).expect("broker");
    broker.startup().expect("startup");

    // Pump 2 inbound frames (fills capacity=2); 3rd hits explicit backpressure (zero silent drop)
    for seq in 0..2_u32 {
        let f = AudioFrame::new_pcm16le_20ms_16khz(
            vec![0x77; PCM16LE_20MS_16KHZ_BYTES],
            u64::from(seq),
            f64::from(seq * 20),
            None,
        )
        .expect("f");
        voice.push_inbound(f).expect("in");
    }
    let overflow =
        AudioFrame::new_pcm16le_20ms_16khz(vec![0x77; PCM16LE_20MS_16KHZ_BYTES], 2, 40.0, None)
            .expect("ov");
    assert!(matches!(
        voice.push_inbound(overflow),
        Err(VoiceError::MediaBackpressureOverflow { capacity: 2 })
    ));

    // Concurrent Events publish on the same tenant does not touch Voice binary queues
    let ev = EventEnvelope::new(EventEnvelopeInput {
        protocol_version: EVENTS_PROTOCOL_VERSION.to_owned(),
        event_id: "ev-mix-1".to_owned(),
        event_type: "calls.started".to_owned(),
        topic: "calls.lifecycle".to_owned(),
        timestamp: "2026-12-29T05:00:00Z".to_owned(),
        tenant_id: TenantId::new("tenant-mix").expect("t"),
        principal_id: PrincipalId::new("p1").expect("p"),
        payload: Map::new(),
        correlation_id: None,
    })
    .expect("ev");
    assert_eq!(broker.publish(&ev).expect("pub").matched_connections, 0);
    assert_eq!(voice.metrics().inbound_queue_depth, 2);
    assert_eq!(voice.pop_inbound().expect("f0").sequence(), 0);
    assert_eq!(voice.pop_inbound().expect("f1").sequence(), 1);
    assert_eq!(voice.metrics().queued_bytes, 0);
    broker.shutdown().expect("shutdown");
}

#[test]
fn wp87_p1_untagged_barge_in_fencing_and_p2_negative_bounds() {
    // P1: Untagged (turn_id: None) outbound frames queued before barge-in are purged,
    // and untagged outbound frames pushed after barge-in are fenced.
    let mut sess = VoiceHotPathSession::new(
        TenantId::new("tenant-untagged").expect("t"),
        CallId::new("call-untagged").expect("c"),
        4,
        true,
    )
    .expect("sess");

    let untagged_pre =
        AudioFrame::new_pcm16le_20ms_16khz(vec![0x99; PCM16LE_20MS_16KHZ_BYTES], 0, 0.0, None)
            .expect("pre");
    assert_eq!(
        sess.push_outbound(untagged_pre).expect("push pre"),
        OutboundEnqueueOutcome::Enqueued
    );
    // Session Debug also redacts queued raw audio bytes (SEC-006)
    let sess_dbg = format!("{sess:?}");
    assert!(sess_dbg.contains("<redacted 640 bytes>"));
    assert!(!sess_dbg.contains("153")); // 0x99 = 153

    let report = sess.trigger_barge_in().expect("barge-in");
    assert_eq!(report.purged_outbound_frames, 1);
    assert_eq!(report.purged_outbound_bytes, PCM16LE_20MS_16KHZ_BYTES);
    assert_eq!(sess.metrics().outbound_queue_depth, 0);

    let untagged_post =
        AudioFrame::new_pcm16le_20ms_16khz(vec![0x88; PCM16LE_20MS_16KHZ_BYTES], 1, 20.0, None)
            .expect("post");
    assert_eq!(
        sess.push_outbound(untagged_post).expect("fenced"),
        OutboundEnqueueOutcome::DroppedStaleTurn {
            stale_turn_id: None,
            active_turn_id: 1,
        }
    );
    assert_eq!(sess.metrics().stale_turn_frames_dropped, 1);

    // P2: strict_sequence rejects out-of-order and u64::MAX duplicate
    let mut seq_sess = VoiceHotPathSession::new(
        TenantId::new("tenant-seq").expect("t"),
        CallId::new("call-seq").expect("c"),
        4,
        true,
    )
    .expect("seq_sess");
    seq_sess
        .push_inbound(
            AudioFrame::new_pcm16le_20ms_16khz(
                vec![0x11; PCM16LE_20MS_16KHZ_BYTES],
                u64::MAX,
                0.0,
                None,
            )
            .expect("max"),
        )
        .expect("ok max");
    assert!(matches!(
        seq_sess.push_inbound(
            AudioFrame::new_pcm16le_20ms_16khz(
                vec![0x11; PCM16LE_20MS_16KHZ_BYTES],
                u64::MAX,
                20.0,
                None,
            )
            .expect("dup max"),
        ),
        Err(VoiceError::OutOfOrderAudioFrame { .. })
    ));

    // P2: Invalid bounds (capacity=0, empty payload, bad rate/channels, NaN/negative timestamp)
    assert!(VoiceHotPathSession::new(
        TenantId::new("tenant-bad").expect("t"),
        CallId::new("call-bad").expect("c"),
        0,
        false
    )
    .is_err());
    assert!(AudioFrame::new(vec![], AudioFormat::Pcm16Le, 16_000, 1, 0, 0.0, None).is_err());
    assert!(AudioFrame::new(vec![1], AudioFormat::Pcm16Le, 4_000, 1, 0, 0.0, None).is_err());
    assert!(AudioFrame::new(vec![1], AudioFormat::Pcm16Le, 16_000, 0, 0, 0.0, None).is_err());
    assert!(AudioFrame::new(vec![1], AudioFormat::Pcm16Le, 16_000, 1, 0, f64::NAN, None).is_err());
    assert!(AudioFrame::new(vec![1], AudioFormat::Pcm16Le, 16_000, 1, 0, -1.0, None).is_err());
}
