//! Negotiated Hysteria fixed-rate transmission over a QUIC per-path pacer.
//! QUIC uses its handshake controller until HTTP/3 auth selects profiled BBR or Brutal.
pub(crate) mod feedback;
use feedback::Feedback;
use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics, NewRenoConfig};
use quinn_proto::{RttEstimator, SpaceId};
use std::sync::Mutex;
use std::{
    any::Any,
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub(crate) const MAX_RATE: u64 = u32::MAX as u64 * 125_000;

pub(crate) fn bytes_per_second(mbps: u64) -> io::Result<u64> {
    u32::try_from(mbps)
        .map(|v| u64::from(v) * 125_000)
        .map_err(|_| crate::invalid("Hysteria2 rate exceeds protocol limits"))
}

const HANDSHAKE: u64 = u64::MAX;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CongestionControl {
    Bbr(crate::BbrProfile),
    Brutal { bytes_per_second: u64 },
}

pub(crate) struct Rate {
    selected: AtomicU64,
    profile: crate::BbrProfile,
}
impl Rate {
    pub fn new(profile: crate::BbrProfile) -> Self {
        Self {
            profile,
            selected: AtomicU64::new(HANDSHAKE),
        }
    }
    pub fn set(&self, bytes_per_second: u64) {
        self.selected.store(bytes_per_second, Ordering::Relaxed);
    }
    fn get(&self) -> u64 {
        self.selected.load(Ordering::Relaxed)
    }
    pub fn control(&self) -> CongestionControl {
        match self.get() {
            0 | HANDSHAKE => CongestionControl::Bbr(self.profile),
            bytes_per_second => CongestionControl::Brutal { bytes_per_second },
        }
    }
}

impl ControllerFactory for Rate {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Negotiated {
            feedback: Mutex::new(Feedback::new(self.profile, mtu)),
            mode: self,
            handshake: Arc::new(NewRenoConfig::default()).build(now, mtu),
            epoch: now,
            counts: Default::default(),
            delivery: 1.0,
            rtt: Duration::ZERO,
            mtu,
        })
    }
}

#[derive(Default, Copy, Clone)]
struct Counts {
    second: u64,
    ack: u64,
    lost: u64,
}

struct Negotiated {
    mode: Arc<Rate>,
    handshake: Box<dyn Controller>,
    feedback: Mutex<Feedback>,
    epoch: Instant,
    counts: [Counts; 5],
    delivery: f64,
    rtt: Duration,
    mtu: u16,
}

impl Negotiated {
    fn nanos(&self, now: Instant) -> u64 {
        // Zero is reserved for an absent sample in reference timestamp arithmetic.
        now.saturating_duration_since(self.epoch)
            .as_nanos()
            .min(u128::from(u64::MAX - 1)) as u64
            + 1
    }
    fn slot(&mut self, now: Instant) -> &mut Counts {
        let second = now.saturating_duration_since(self.epoch).as_secs();
        let pos = (second % self.counts.len() as u64) as usize;
        let slot = &mut self.counts[pos];
        if slot.second != second {
            *slot = Counts {
                second,
                ..Counts::default()
            };
        }
        slot
    }

    fn update_delivery(&mut self, now: Instant) {
        let second = now.saturating_duration_since(self.epoch).as_secs();
        let mut ack = 0;
        let mut lost = 0;
        for slot in &self.counts {
            if second.saturating_sub(slot.second) <= 5 {
                ack += slot.ack;
                lost += slot.lost;
            }
        }
        let total = ack + lost;
        self.delivery = if total < 50 {
            1.0
        } else {
            (ack as f64 / total as f64).max(0.8)
        };
    }

    fn paced_rate(&self) -> u64 {
        (self.mode.get() as f64 / self.delivery) as u64
    }
}

impl Controller for Negotiated {
    fn on_sent(&mut self, now: Instant, bytes: u64, last: u64) {
        if self.mode.get() == HANDSHAKE {
            self.handshake.on_sent(now, bytes, last);
        }
    }
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        limited: bool,
        rtt: &RttEstimator,
    ) {
        self.rtt = rtt.get();
        self.feedback
            .get_mut()
            .unwrap()
            .sender
            .rtt(rtt.min().as_nanos().min(u128::from(u64::MAX)) as u64);
        match self.mode.get() {
            HANDSHAKE => self.handshake.on_ack(now, sent, bytes, limited, rtt),
            0 => {}
            _ => self.slot(now).ack += 1,
        }
    }
    fn on_packet_sent(&mut self, now: Instant, bytes: u16, number: u64, space: SpaceId) {
        if self.mode.get() == 0 && space == SpaceId::Data {
            let time = self.nanos(now);
            self.feedback.get_mut().unwrap().sent(time, number, bytes);
        }
    }
    fn on_packet_acked(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u16,
        number: u64,
        space: SpaceId,
        _limited: bool,
        _rtt: &RttEstimator,
    ) {
        if self.mode.get() == 0 && space == SpaceId::Data {
            let time = self.nanos(now);
            self.feedback.get_mut().unwrap().acked(time, number, bytes);
        }
    }
    fn on_packet_lost(&mut self, now: Instant, bytes: u16, number: u64, space: SpaceId) {
        match self.mode.get() {
            0 if space == SpaceId::Data => {
                let time = self.nanos(now);
                self.feedback.get_mut().unwrap().lost(time, number, bytes);
            }
            0 | HANDSHAKE => {}
            _ => self.slot(now).lost += 1,
        }
    }
    fn on_end_acks(&mut self, now: Instant, flight: u64, limited: bool, largest: Option<u64>) {
        match self.mode.get() {
            HANDSHAKE => self.handshake.on_end_acks(now, flight, limited, largest),
            0 => {
                let time = self.nanos(now);
                self.feedback
                    .get_mut()
                    .unwrap()
                    .end_acks(time, flight, limited);
            }
            _ => self.update_delivery(now),
        }
    }
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        match self.mode.get() {
            HANDSHAKE => self
                .handshake
                .on_congestion_event(now, sent, persistent, lost),
            0 => self.feedback.get_mut().unwrap().finish(),
            _ => self.update_delivery(now),
        }
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu;
        self.handshake.on_mtu_update(mtu);
        self.feedback.get_mut().unwrap().sender.mtu(mtu);
    }
    fn window(&self) -> u64 {
        match self.mode.get() {
            HANDSHAKE => return self.handshake.window(),
            // Quinn counts the pending datagram in its admission test. The reference
            // permits sending one datagram whenever prior flight is below cwnd.
            0 => {
                let mut feedback = self.feedback.lock().unwrap();
                feedback.finish();
                return feedback.sender.window().saturating_add(u64::from(self.mtu));
            }
            _ => {}
        }
        if self.rtt.is_zero() {
            return 10240;
        }
        // Keep two bandwidth-delay products in flight. Quinn tests the budget including
        // the next datagram, so retain room to send one packet even at very small RTT.
        let bdp = 2.0 * self.paced_rate() as f64 * self.rtt.as_secs_f64();
        (bdp as u64).saturating_add(u64::from(self.mtu) + 1)
    }

    fn metrics(&self) -> ControllerMetrics {
        if self.mode.get() == HANDSHAKE {
            return self.handshake.metrics();
        }
        let mut metrics = ControllerMetrics::default();
        if self.mode.get() == 0 {
            let mut feedback = self.feedback.lock().unwrap();
            feedback.finish();
            metrics.congestion_window =
                feedback.sender.window().saturating_add(u64::from(self.mtu));
            metrics.pacer_rate = Some((feedback.sender.pacing() / 8).max(65_536));
        } else {
            metrics.congestion_window = self.window();
            metrics.pacer_rate = Some(self.paced_rate());
        }
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            mode: self.mode.clone(),
            handshake: self.handshake.clone_box(),
            feedback: Mutex::new(self.feedback.lock().unwrap().clone()),
            epoch: self.epoch,
            counts: self.counts,
            delivery: self.delivery,
            rtt: self.rtt,
            mtu: self.mtu,
        })
    }
    fn initial_window(&self) -> u64 {
        if self.mode.get() == HANDSHAKE {
            self.handshake.initial_window()
        } else {
            self.window()
        }
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pacing_is_independent_of_window_and_compensates_observed_packet_loss() {
        let rate = Arc::new(Rate::new(Default::default()));
        let start = Instant::now();
        let mut cc = rate
            .clone()
            .build(start, 1200)
            .into_any()
            .downcast::<Negotiated>()
            .ok()
            .unwrap();
        rate.set(bytes_per_second(4).unwrap());
        assert_eq!(cc.metrics().pacer_rate, Some(500_000));
        cc.rtt = Duration::from_millis(100);
        cc.slot(start).ack = 40;
        for pn in 0..20 {
            cc.on_packet_lost(start, 1200, pn, SpaceId::Data);
        }
        cc.on_end_acks(start, 0, false, Some(80));
        assert_eq!(cc.metrics().pacer_rate, Some(625_000));
        assert_eq!(cc.window(), 126_201);
        cc.on_end_acks(start + Duration::from_secs(8), 0, false, None);
        assert_eq!(cc.metrics().pacer_rate, Some(500_000));
    }
}
