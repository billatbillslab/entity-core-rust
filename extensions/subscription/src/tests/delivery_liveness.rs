//! ⛔ **A subscription's stored capability is checked LIVE at each delivery**
//! (A-67 DRAFT 3 Amendment 1 §13.1; the end, Amendment 2 §14.1; arch
//! `ROUTING-2026-11-28-i-…` A-28i-1).
//!
//! browser-rust's teardown leg (b), at a core-rust holder: the share was taken
//! back, the reader's tokens revoked, its `tree:get` answered `403` — and the
//! subscription still delivered the next edit. The rows drive the live road:
//! `subscribe` through the handler, an engine hooked into the tree, a real
//! delivery function behind [`Engine::start`], then writes under `app/`.

#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use std::time::Duration;

use entity_entity::Entity;
use entity_handler::STATUS_OK;
use entity_store::{ExecutionContext, WritePipeline};

use super::reload_tests::Fixture;
use crate::engine::{DeliveryRequest, Engine};
use crate::SubscriptionHandler;

struct Live {
    engine: Arc<Engine>,
    notifying: Arc<entity_store::NotifyingLocationIndex>,
    rx: tokio::sync::mpsc::UnboundedReceiver<DeliveryRequest>,
    cap: Entity,
}

/// `subscribe` on the live road, workers started; returns what a write needs.
async fn subscribed(f: &Fixture) -> Live {
    let notifying = Arc::new(entity_store::NotifyingLocationIndex::new(
        f.index.clone(),
        Arc::new(|_| {}),
    ));
    let engine = Arc::new(f.engine_over(notifying.clone()));
    let handler = SubscriptionHandler::new(
        engine.clone(),
        f.store.clone(),
        f.index.clone(),
        f.pid.clone(),
    )
    .with_local_identity(f.local_identity.content_hash);
    let (cap, sig) = f.subscriber_cap(true).await;
    let r = f.subscribe(&handler, &cap, &sig, true).await;
    assert_eq!(r.status, STATUS_OK, "the subscribe was not answered 200");
    notifying.register_hook(engine.clone());
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let deliver: crate::engine::DeliverFn = Arc::new(move |req: DeliveryRequest| {
        let tx = tx.clone();
        Box::pin(async move {
            let _ = tx.send(req);
            Ok(())
        })
    });
    *engine.deliver.write().unwrap() = Some(deliver);
    let _workers = engine.start();
    Live {
        engine,
        notifying,
        rx,
        cap,
    }
}

/// One write under `app/`, and the deliveries it produced.
async fn write(f: &Fixture, live: &mut Live, bytes: &[u8]) -> Vec<DeliveryRequest> {
    let h = f
        .store
        .put(Entity::new("app/data", bytes.to_vec()).unwrap())
        .unwrap();
    let cascade = live
        .notifying
        .set_async(&format!("/{}/app/x", f.pid), h, ExecutionContext::default())
        .await;
    assert!(cascade.binding_committed, "{cascade:?}");
    let mut out = Vec::new();
    while let Ok(Some(req)) = tokio::time::timeout(Duration::from_millis(300), live.rx.recv()).await
    {
        out.push(req);
    }
    out
}

fn records(f: &Fixture) -> Vec<String> {
    f.index
        .list(&format!("/{}/system/subscription/", f.pid))
        .into_iter()
        .map(|e| e.path)
        .collect()
}

fn lost_reasons(f: &Fixture) -> Vec<String> {
    f.index
        .list(&format!("/{}/system/runtime/chain-errors/lost/", f.pid))
        .into_iter()
        .map(|e| e.path)
        .collect()
}

/// The row: a delivery (the control), then the subscriber's capability is
/// revoked — a §5.1 marker, the sole revocation authority — and the next
/// write delivers NOTHING, the subscription is gone (record and engine), and
/// its `lost` marker carries `capability_revoked`.
///
/// Mutation: `live_at_delivery`'s call deleted from `deliver_notification` →
/// the second write delivers, and the record stays.
#[tokio::test]
async fn a_revoked_subscriber_is_delivered_nothing_more_and_the_subscription_ends() {
    let f = Fixture::new();
    let mut live = subscribed(&f).await;
    let [record] = records(&f).try_into().expect("one subscription record");
    let sub_id = record.rsplit('/').next().unwrap().to_string();

    assert_eq!(
        write(&f, &mut live, b"before the take-back").await.len(),
        1,
        "the control: a live subscriber is delivered the edit"
    );

    entity_handler::write_revocation_marker_async(
        &f.pid,
        &live.cap.content_hash,
        f.local_identity.content_hash,
        None,
        1,
        f.store.as_ref(),
        f.writer().as_ref(),
    )
    .await
    .unwrap();

    let after = write(&f, &mut live, b"after the take-back").await;
    assert!(
        after.is_empty(),
        "§13.1: a revoked subscriber was delivered {} notification(s)",
        after.len()
    );
    assert!(
        records(&f).is_empty(),
        "§13.1: the subscription record outlived its revoked capability: {:?}",
        records(&f)
    );
    assert!(
        live.engine
            .find_renewal(
                f.sub_identity.content_hash,
                &format!("/{}/app/*", f.pid),
                &format!("/{}/user/inbox", f.pid),
            )
            .is_none()
            && live
                .engine
                .find_renewal(
                    f.sub_identity.content_hash,
                    &format!("/{}/app/*", f.pid),
                    "user/inbox",
                )
                .is_none(),
        "§13.1: the engine still holds {sub_id}"
    );
    let lost = lost_reasons(&f);
    assert!(
        lost.iter().any(|p| p.contains("/capability_revoked/")),
        "§14.1: no `lost` marker carries `capability_revoked`: {lost:?}"
    );

    assert!(
        write(&f, &mut live, b"a third edit").await.is_empty(),
        "an ended subscription delivered again"
    );
}

/// The control's own falsifier: a subscription whose capability stays live is
/// delivered every edit and ends nothing — so the row above measures the
/// revocation, not a check that refuses everything.
#[tokio::test]
async fn a_live_subscriber_is_delivered_every_edit_and_binds_no_lost_marker() {
    let f = Fixture::new();
    let mut live = subscribed(&f).await;
    for n in 0..3u8 {
        assert_eq!(write(&f, &mut live, &[n]).await.len(), 1, "edit {n}");
    }
    assert_eq!(records(&f).len(), 1);
    assert!(lost_reasons(&f).is_empty(), "{:?}", lost_reasons(&f));
}

/// ⛔ **A liveness read that FAILED is not a verdict** (R-28f-1, our
/// `ROUTING-2026-11-28-f-…`): the notification is withheld — `lost` binds
/// `storage_error` — and the subscription is NOT ended. §13.1 ends on *"when
/// it is not [live]"* and §14.1 binds *"the code the failed check answers"*;
/// a read that could not run answered neither. The last write is the
/// evidence that it stayed armed: once the store reads again, it delivers.
///
/// Mutation: the `Err` arm of `live_at_delivery` ending the subscription
/// (`end: true`) → the record is gone and the recovered write delivers
/// nothing.
#[tokio::test]
async fn a_liveness_read_that_fails_withholds_the_notification_and_ends_nothing() {
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let f = Fixture::over(cold.clone());
    let mut live = subscribed(&f).await;
    let [record] = records(&f).try_into().expect("one subscription record");

    assert_eq!(
        write(&f, &mut live, b"before the fault").await.len(),
        1,
        "the control: a live subscriber is delivered the edit"
    );

    cold.make_unreadable(live.cap.content_hash);
    let during = write(&f, &mut live, b"during the fault").await;
    assert!(
        during.is_empty(),
        "an unverified capability was delivered {} notification(s)",
        during.len()
    );
    let lost = lost_reasons(&f);
    assert!(
        lost.iter().any(|p| p.contains("/storage_error/")),
        "the withheld notification left no `lost` marker naming `storage_error`: {lost:?}"
    );
    assert_eq!(
        records(&f),
        vec![record.clone()],
        "a read failure ended the subscription"
    );

    cold.make_readable(live.cap.content_hash);
    assert_eq!(
        write(&f, &mut live, b"after the fault").await.len(),
        1,
        "the subscription did not stay armed across a read failure"
    );
    assert!(
        !lost_reasons(&f).iter().any(|p| p.contains("/capability_")),
        "a read failure was recorded as a liveness verdict: {:?}",
        lost_reasons(&f)
    );
}
