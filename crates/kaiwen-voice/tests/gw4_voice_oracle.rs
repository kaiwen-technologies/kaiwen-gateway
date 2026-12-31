//! 100,000-operation 5-seed deterministic randomized oracle for `kaiwen-voice` (`WP-53`)
//! plus `DeterministicLocalVoiceProvider` cancellation/failure qualification (`WP-45`–`WP-48`).

use kaiwen_core::identity::{CallId, TenantId};
use kaiwen_voice::domain::{AudioFrame, VoiceError, PCM16LE_20MS_16KHZ_BYTES};
use kaiwen_voice::hotpath::{OutboundEnqueueOutcome, VoiceHotPathSession};
use kaiwen_voice::provider::{
    DeterministicLocalVoiceProvider, VoiceProviderCapabilities, VoiceProviderError,
    VoiceRealtimeProviderPort,
};

fn next_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[test]
#[allow(clippy::too_many_lines)]
fn gw4_100k_voice_state_machine_oracle_five_seeds() {
    let seeds = [0xA111_u64, 0xB222, 0xC333, 0xD444, 0xE555];
    let ops_per_seed = 20_000_usize;
    let frame_bytes = vec![0x42_u8; PCM16LE_20MS_16KHZ_BYTES];

    for &seed in &seeds {
        let cap = 8_usize;
        let mut sess = VoiceHotPathSession::with_initial_turn_id(
            TenantId::new("tenant-oracle").expect("t"),
            CallId::new("call-oracle").expect("c"),
            cap,
            false,
            1,
        )
        .expect("sess");

        let mut model_turn: u64 = 1;
        let mut model_in_depth: usize = 0;
        let mut model_out_depth: usize = 0;
        let mut rng = seed;

        for step in 0..ops_per_seed {
            let op = next_u64(&mut rng) % 10;
            match op {
                0..=1 => {
                    // Inbound enqueue
                    let f = AudioFrame::new_pcm16le_20ms_16khz(
                        frame_bytes.clone(),
                        step as u64,
                        0.0,
                        Some(model_turn),
                    )
                    .expect("f");
                    match sess.push_inbound(f) {
                        Ok(()) => {
                            assert!(model_in_depth < cap);
                            model_in_depth += 1;
                        }
                        Err(VoiceError::MediaBackpressureOverflow { capacity }) => {
                            assert_eq!(capacity, cap);
                            assert_eq!(model_in_depth, cap);
                        }
                        other => panic!("unexpected inbound result: {other:?}"),
                    }
                }
                2..=3 => {
                    // Inbound dequeue
                    let popped = sess.pop_inbound();
                    if model_in_depth > 0 {
                        assert!(popped.is_some());
                        model_in_depth -= 1;
                    } else {
                        assert!(popped.is_none());
                    }
                }
                4..=6 => {
                    // Outbound enqueue across stale / active / future / untagged turns
                    let turn_choice = next_u64(&mut rng) % 4;
                    let turn_opt = match turn_choice {
                        0 => Some(model_turn.saturating_sub(1)),
                        1 => Some(model_turn),
                        2 => Some(model_turn.saturating_add(1)),
                        _ => None,
                    };
                    let f = AudioFrame::new_pcm16le_20ms_16khz(
                        frame_bytes.clone(),
                        step as u64,
                        0.0,
                        turn_opt,
                    )
                    .expect("f");
                    match sess.push_outbound(f) {
                        Ok(OutboundEnqueueOutcome::Enqueued) => {
                            assert_eq!(turn_opt, Some(model_turn));
                            assert!(model_out_depth < cap);
                            model_out_depth += 1;
                        }
                        Ok(OutboundEnqueueOutcome::DroppedStaleTurn {
                            stale_turn_id,
                            active_turn_id,
                        }) => {
                            assert_eq!(active_turn_id, model_turn);
                            assert!(stale_turn_id.is_none_or(|t| t < model_turn));
                        }
                        Err(VoiceError::FutureTurnAudioFrame {
                            active_turn_id,
                            frame_turn_id,
                        }) => {
                            assert_eq!(active_turn_id, model_turn);
                            assert!(frame_turn_id > model_turn);
                        }
                        Err(VoiceError::MediaBackpressureOverflow { capacity }) => {
                            assert_eq!(capacity, cap);
                            assert_eq!(model_out_depth, cap);
                        }
                        other => panic!("unexpected outbound result: {other:?}"),
                    }
                }
                7..=8 => {
                    // Outbound dequeue
                    let popped = sess.pop_outbound();
                    if model_out_depth > 0 {
                        let frame = popped.expect("expected outbound frame");
                        assert_eq!(frame.turn_id(), Some(model_turn));
                        model_out_depth -= 1;
                    } else {
                        assert!(popped.is_none());
                    }
                }
                _ => {
                    // Barge-in purges all queued frames from previous turn
                    let rep = sess.trigger_barge_in().expect("barge-in");
                    assert_eq!(rep.previous_turn_id, model_turn);
                    assert_eq!(rep.new_turn_id, model_turn + 1);
                    assert_eq!(rep.purged_outbound_frames, model_out_depth);
                    assert_eq!(
                        rep.purged_outbound_bytes,
                        model_out_depth * PCM16LE_20MS_16KHZ_BYTES
                    );
                    model_turn += 1;
                    model_out_depth = 0;
                }
            }

            let m = sess.metrics();
            assert_eq!(m.inbound_queue_depth, model_in_depth);
            assert_eq!(m.outbound_queue_depth, model_out_depth);
            assert_eq!(
                m.queued_bytes,
                (model_in_depth + model_out_depth) * PCM16LE_20MS_16KHZ_BYTES
            );
        }

        sess.close();
        assert_eq!(sess.metrics().queued_bytes, 0);
        assert!(matches!(
            sess.trigger_barge_in(),
            Err(VoiceError::SessionClosed)
        ));
        let dummy =
            AudioFrame::new_pcm16le_20ms_16khz(frame_bytes.clone(), 1, 0.0, None).expect("d");
        assert!(matches!(
            sess.push_outbound(dummy),
            Err(VoiceError::SessionClosed)
        ));
    }
}

#[test]
fn deterministic_local_voice_provider_cancellation_and_failure_contract() {
    let caps = VoiceProviderCapabilities {
        streaming_input: true,
        streaming_output: true,
        barge_in_cancellation: true,
        playback_clear_ack: false,
    };
    let mut provider = DeterministicLocalVoiceProvider::new(caps, 4);
    let pcm = vec![0x55_u8; PCM16LE_20MS_16KHZ_BYTES];

    // Normal send + failure recovery
    provider
        .send_audio(AudioFrame::new_pcm16le_20ms_16khz(pcm.clone(), 0, 0.0, Some(1)).expect("f"))
        .expect("send");
    assert_eq!(provider.inbound_frames_received(), 1);
    provider.inject_send_failure();
    assert!(matches!(
        provider.send_audio(
            AudioFrame::new_pcm16le_20ms_16khz(pcm.clone(), 1, 20.0, Some(1)).expect("f")
        ),
        Err(VoiceProviderError::ProviderFailure { .. })
    ));

    // Stage turn-1 and turn-2 outputs; cancel turn-1 -> purges turn-1, keeps turn-2, honest ack!
    provider.stage_output(
        AudioFrame::new_pcm16le_20ms_16khz(pcm.clone(), 0, 0.0, Some(1)).expect("o1"),
    );
    provider.stage_output(
        AudioFrame::new_pcm16le_20ms_16khz(pcm.clone(), 1, 20.0, Some(2)).expect("o2"),
    );
    let ack = provider.request_cancel_turn(1).expect("cancel");
    assert!(ack.cancel_requested);
    assert!(ack.provider_cancelled);
    assert!(!ack.provider_playback_cleared); // honestly false because capability is false
    assert!(!ack.playback_confirmed); // never claimed at provider boundary
    assert_eq!(provider.pending_output_len(), 1);
    assert_eq!(
        provider.poll_output().expect("poll").expect("f").turn_id(),
        Some(2)
    );

    provider.close();
    assert!(matches!(
        provider.poll_output(),
        Err(VoiceProviderError::Closed)
    ));
}
