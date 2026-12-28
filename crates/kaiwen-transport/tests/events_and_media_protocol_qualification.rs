//! Qualification tests for frozen `/ws/events/v1` (`WP-25`–`WP-31`) and
//! `/ws/synthetic-media/v1` (`WP-32`–`WP-38`) wire protocols and resource bounds.

#![forbid(unsafe_code)]

use std::sync::Arc;

use kaiwen_transport::events_protocol::{
    is_valid_topic, is_valid_topic_pattern, topic_matches_pattern, validate_events_query_params,
    EventsAction, EventsSessionStateMachine, GlobalEventsQueueBudget, MAX_EVENTS_FRAME_BYTES,
    MAX_QUEUED_EVENTS_PER_CONN, MAX_SUBSCRIPTIONS_PER_CONN,
};
use kaiwen_transport::media_protocol::{
    MediaAction, MediaCallPhase, SyntheticMediaSessionStateMachine, MEDIA_INBOUND_QUEUE_CAPACITY,
    PCM16LE_FRAME_BYTES,
};
use serde_json::{json, Value};

#[test]
fn events_query_params_and_topic_validation_match_frozen_contract() {
    assert!(validate_events_query_params(None).is_ok());
    assert!(validate_events_query_params(Some("ticket=abc123")).is_ok());
    assert_eq!(
        validate_events_query_params(Some("token=secret"))
            .unwrap_err()
            .0,
        1008
    );
    assert_eq!(
        validate_events_query_params(Some("ACCESS_TOKEN=secret"))
            .unwrap_err()
            .0,
        1008
    );
    assert_eq!(
        validate_events_query_params(Some("Authorization=Bearer"))
            .unwrap_err()
            .0,
        1008
    );

    assert!(is_valid_topic("calls.started"));
    assert!(is_valid_topic("a"));
    assert!(!is_valid_topic(""));
    assert!(!is_valid_topic("Calls.Started"));
    assert!(!is_valid_topic("calls.*"));

    assert!(is_valid_topic_pattern("calls.started"));
    assert!(is_valid_topic_pattern("calls.*"));
    assert!(!is_valid_topic_pattern("*"));
    assert!(!is_valid_topic_pattern("calls.*.ended"));
    assert!(topic_matches_pattern("calls.started", "calls.*"));
    assert!(!topic_matches_pattern("calls", "calls.*"));
}

#[test]
#[allow(clippy::too_many_lines, clippy::cast_precision_loss)]
fn events_protocol_enforces_auth_spoofing_publish_disable_depth_size_and_rate_limit() {
    let budget = Arc::new(GlobalEventsQueueBudget::default());
    let mut sm = EventsSessionStateMachine::new(
        "conn_evt_0123456789abcdef",
        "tenant-a",
        "principal-1",
        vec!["events.subscribe".to_owned()],
        100.0,
        Arc::clone(&budget),
    );

    let ready: Value = serde_json::from_str(&sm.session_ready_frame()).expect("ready json");
    assert_eq!(ready["protocol_version"], "v1");
    assert_eq!(ready["type"], "session.ready");
    assert_eq!(ready["tenant_id"], "tenant-a");

    // Oversized frame -> 1009
    let big = vec![b'a'; MAX_EVENTS_FRAME_BYTES + 1];
    assert!(matches!(
        sm.handle_client_frame(&big, 100.0, |_, _, _| true),
        EventsAction::Close { code: 1009, .. }
    ));

    // Excessive nesting depth (> 16) -> 1007
    let deep = format!("{}{}", "[".repeat(18), "]".repeat(18));
    assert!(matches!(
        sm.handle_client_frame(deep.as_bytes(), 100.0, |_, _, _| true),
        EventsAction::Close { code: 1007, .. }
    ));

    // Missing protocol_version -> 1008
    assert!(matches!(
        sm.handle_client_frame(br#"{"type":"session.ping"}"#, 100.0, |_, _, _| true),
        EventsAction::Close { code: 1008, .. }
    ));

    // Forged tenant_id / principal_id -> 1008 FORBIDDEN_IDENTITY_CLAIM
    assert!(matches!(
        sm.handle_client_frame(
            br#"{"protocol_version":"v1","type":"session.ping","tenant_id":"evil"}"#,
            100.0,
            |_, _, _| true
        ),
        EventsAction::Close {
            code: 1008,
            reason: "FORBIDDEN_IDENTITY_CLAIM",
            ..
        }
    ));

    // events.publish -> 1008 FORBIDDEN_PUBLISH
    assert!(matches!(
        sm.handle_client_frame(
            br#"{"protocol_version":"v1","type":"events.publish","topic":"a"}"#,
            100.0,
            |_, _, _| true
        ),
        EventsAction::Close {
            code: 1008,
            reason: "FORBIDDEN_PUBLISH",
            ..
        }
    ));

    // Boolean or float seq rejected -> 1007
    assert!(matches!(
        sm.handle_client_frame(
            br#"{"protocol_version":"v1","type":"session.ping","seq":true}"#,
            100.0,
            |_, _, _| true
        ),
        EventsAction::Close { code: 1007, .. }
    ));
    assert!(matches!(
        sm.handle_client_frame(
            br#"{"protocol_version":"v1","type":"session.ping","seq":1.5}"#,
            100.0,
            |_, _, _| true
        ),
        EventsAction::Close { code: 1007, .. }
    ));
    // Empty topic_pattern / subscription_id -> 1007
    assert!(matches!(
        sm.handle_client_frame(
            br#"{"protocol_version":"v1","type":"events.subscribe","topic_pattern":""}"#,
            100.0,
            |_, _, _| true
        ),
        EventsAction::Close { code: 1007, .. }
    ));
    assert!(matches!(
        sm.handle_client_frame(
            br#"{"protocol_version":"v1","type":"events.unsubscribe","subscription_id":""}"#,
            100.0,
            |_, _, _| true
        ),
        EventsAction::Close { code: 1007, .. }
    ));

    // Valid subscribe + tenant isolation + bounded queue + slow-consumer overflow
    let sub_act = sm.handle_client_frame(
        br#"{"protocol_version":"v1","type":"events.subscribe","topic_pattern":"calls.*","request_id":"req-1"}"#,
        100.0,
        |t, _p, pat| t == "tenant-a" && pat == "calls.*",
    );
    let EventsAction::SendJson(sub_txt) = sub_act else {
        panic!("expected SendJson subscribed");
    };
    let sub_v: Value = serde_json::from_str(&sub_txt).expect("sub json");
    assert_eq!(sub_v["type"], "events.subscribed");
    assert_eq!(sub_v["request_id"], "req-1");

    // Cross-tenant event strictly ignored (zero leakage)
    assert_eq!(
        sm.enqueue_delivery("tenant-b", "calls.started", &json!({"id": "e1"})),
        Ok(None)
    );
    assert_eq!(sm.queued_events(), 0);

    // Same-tenant matching event enqueued up to 128, 129th triggers 1008 slow-consumer close
    for i in 0..MAX_QUEUED_EVENTS_PER_CONN {
        assert_eq!(
            sm.enqueue_delivery("tenant-a", "calls.started", &json!({"seq": i})),
            Ok(None)
        );
    }
    assert_eq!(sm.queued_events(), MAX_QUEUED_EVENTS_PER_CONN);
    assert!(matches!(
        sm.enqueue_delivery("tenant-a", "calls.started", &json!({"seq": 999})),
        Err(EventsAction::Close { code: 1008, .. })
    ));

    // Popping releases global budget cleanly
    while sm.pop_delivery().is_some() {}
    assert_eq!(budget.used_bytes(), 0);

    // Subscription limit (32 max)
    let mut sm2 = EventsSessionStateMachine::new(
        "conn_evt_limit",
        "tenant-a",
        "p1",
        vec![],
        200.0,
        Arc::clone(&budget),
    );
    for i in 0..MAX_SUBSCRIPTIONS_PER_CONN {
        let frame = format!(
            r#"{{"protocol_version":"v1","type":"events.subscribe","topic_pattern":"t.{i}"}}"#
        );
        let act = sm2.handle_client_frame(frame.as_bytes(), 200.0 + (i as f64), |_, _, _| true);
        assert!(matches!(act, EventsAction::SendJson(_)));
    }
    let over = sm2.handle_client_frame(
        br#"{"protocol_version":"v1","type":"events.subscribe","topic_pattern":"t.over"}"#,
        300.0,
        |_, _, _| true,
    );
    let EventsAction::SendJson(err_txt) = over else {
        panic!("expected SUBSCRIPTION_LIMIT_EXCEEDED");
    };
    assert!(err_txt.contains("SUBSCRIPTION_LIMIT_EXCEEDED"));

    // Rate-limit burst exhaustion: 40 burst tokens -> 41, 42 RATE_LIMITED, 43rd -> 1008 Close
    let mut sm3 = EventsSessionStateMachine::new(
        "conn_evt_rl",
        "tenant-a",
        "p1",
        vec![],
        500.0,
        Arc::clone(&budget),
    );
    for _ in 0..40 {
        let act = sm3.handle_client_frame(
            br#"{"protocol_version":"v1","type":"session.ping","seq":1}"#,
            500.0,
            |_, _, _| true,
        );
        assert!(matches!(act, EventsAction::SendJson(s) if s.contains("session.pong")));
    }
    for _ in 0..2 {
        let act = sm3.handle_client_frame(
            br#"{"protocol_version":"v1","type":"session.ping","seq":2}"#,
            500.0,
            |_, _, _| true,
        );
        assert!(matches!(act, EventsAction::SendJson(s) if s.contains("RATE_LIMITED")));
    }
    let abuse = sm3.handle_client_frame(
        br#"{"protocol_version":"v1","type":"session.ping","seq":3}"#,
        500.0,
        |_, _, _| true,
    );
    assert!(matches!(abuse, EventsAction::Close { code: 1008, .. }));
}

#[test]
#[allow(clippy::too_many_lines)]
fn synthetic_media_protocol_enforces_pcm16le_bounds_turn_fencing_and_clean_drain() {
    let mut sm = SyntheticMediaSessionStateMachine::new(
        "conn_syn_media_0123456789abcdef",
        "tenant-a",
        "call-1",
        vec!["voice.stream".to_owned()],
    );

    let ready: Value = serde_json::from_str(&sm.session_ready_frame()).expect("ready json");
    assert_eq!(ready["event"], "session.ready");
    assert_eq!(ready["protocol_version"], "v1");
    assert_eq!(ready["call_id"], "call-1");

    // Binary frame before call.start -> 1008
    let valid_pcm = vec![0_u8; PCM16LE_FRAME_BYTES];
    assert!(matches!(
        sm.handle_binary_frame(&valid_pcm),
        MediaAction::Close { code: 1008, .. }
    ));

    // call.start with mismatched call_id -> 1008
    assert!(matches!(
        sm.handle_text_frame(r#"{"event":"call.start","call_id":"wrong"}"#, true),
        MediaAction::Close { code: 1008, .. }
    ));

    // Valid call.start -> call.started
    let started = sm.handle_text_frame(r#"{"event":"call.start","call_id":"call-1"}"#, true);
    assert!(matches!(started, MediaAction::SendText(ref s) if s.contains("call.started")));
    assert_eq!(sm.phase(), MediaCallPhase::Active);

    // Wrong binary frame size (!= 640) -> 1003
    assert!(matches!(
        sm.handle_binary_frame(&[0_u8; 320]),
        MediaAction::Close { code: 1003, .. }
    ));

    // Bounded 8-frame inbound queue + BackpressureFull on 9th
    for i in 1..=MEDIA_INBOUND_QUEUE_CAPACITY {
        assert_eq!(
            sm.handle_binary_frame(&valid_pcm),
            MediaAction::AudioQueued {
                queue_depth: i,
                turn_id: 1
            }
        );
    }
    assert_eq!(
        sm.handle_binary_frame(&valid_pcm),
        MediaAction::BackpressureFull
    );

    // call.interrupt unknown field -> 1007
    assert!(matches!(
        sm.handle_text_frame(
            r#"{"event":"call.interrupt","call_id":"call-1","turn_id":1,"extra":1}"#,
            true
        ),
        MediaAction::Close { code: 1007, .. }
    ));

    // call.interrupt future turn -> 1008
    assert!(matches!(
        sm.handle_text_frame(
            r#"{"event":"call.interrupt","call_id":"call-1","turn_id":2}"#,
            true
        ),
        MediaAction::Close { code: 1008, .. }
    ));

    // call.interrupt current turn (1) -> discards 8 queued frames, advances to turn 2, playback_confirmed:false
    let int_act = sm.handle_text_frame(
        r#"{"event":"call.interrupt","call_id":"call-1","turn_id":1,"request_id":"req_1"}"#,
        true,
    );
    let MediaAction::SendText(int_txt) = int_act else {
        panic!("expected call.interrupted");
    };
    let int_v: Value = serde_json::from_str(&int_txt).expect("int json");
    assert_eq!(int_v["event"], "call.interrupted");
    assert_eq!(int_v["interrupted_turn_id"], 1);
    assert_eq!(int_v["new_turn_id"], 2);
    assert_eq!(int_v["locally_discarded_frames"], 8);
    assert_eq!(int_v["playback_confirmed"], false);
    assert_eq!(sm.current_turn_id(), 2);
    assert_eq!(sm.inbound_queue_len(), 0);

    // Stale turn interrupt (turn_id=1 < 2) -> idempotent without advancing turn
    let stale = sm.handle_text_frame(
        r#"{"event":"call.interrupt","call_id":"call-1","turn_id":1}"#,
        true,
    );
    let MediaAction::SendText(stale_txt) = stale else {
        panic!("expected stale call.interrupted");
    };
    let stale_v: Value = serde_json::from_str(&stale_txt).expect("stale json");
    assert_eq!(stale_v["new_turn_id"], 2);
    assert_eq!(stale_v["future_generation_cancelled"], false);
    assert_eq!(stale_v["transport_pending_cancelled"], false);
    assert_eq!(sm.current_turn_id(), 2);

    // P1-2 parity: null seq on ping, null request_id on interrupt -> 1007
    assert!(matches!(
        sm.handle_text_frame(r#"{"event":"session.ping","seq":null}"#, true),
        MediaAction::Close { code: 1007, .. }
    ));
    assert!(matches!(
        sm.handle_text_frame(
            r#"{"event":"call.interrupt","call_id":"call-1","turn_id":2,"request_id":null}"#,
            true
        ),
        MediaAction::Close { code: 1007, .. }
    ));

    // call.end with clean_drain_ok=true -> call.ended + Close 1000
    let end_act = sm.handle_text_frame(r#"{"event":"call.end","call_id":"call-1"}"#, true);
    assert!(matches!(
        end_act,
        MediaAction::SendTextAndClose { code: 1000, .. }
    ));
    assert_eq!(sm.phase(), MediaCallPhase::Ended);

    // Binary after call.end -> 1008
    assert!(matches!(
        sm.handle_binary_frame(&valid_pcm),
        MediaAction::Close { code: 1008, .. }
    ));

    // Failed drain on call.end -> NO call.ended, Close 1011
    let mut sm_fail = SyntheticMediaSessionStateMachine::new(
        "conn_syn_media_fail",
        "tenant-a",
        "call-2",
        vec!["voice.stream".to_owned()],
    );
    let _ = sm_fail.handle_text_frame(r#"{"event":"call.start","call_id":"call-2"}"#, true);
    let end_fail = sm_fail.handle_text_frame(r#"{"event":"call.end","call_id":"call-2"}"#, false);
    assert!(matches!(end_fail, MediaAction::Close { code: 1011, .. }));
}
