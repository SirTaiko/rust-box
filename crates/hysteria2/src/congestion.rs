//! Negotiated Hysteria fixed-rate transmission over a QUIC per-path pacer.
//! Handshake and automatic-rate paths use the transport's adaptive controller.
use quinn::congestion::{BbrConfig, Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::{RttEstimator, SpaceId};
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

#[derive(Default)]
pub(crate) struct Rate(AtomicU64);
impl Rate {
    pub fn set(&self, bytes_per_second: u64) {
        self.0.store(bytes_per_second, Ordering::Relaxed);
    }
    fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

impl ControllerFactory for Rate {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Negotiated {
            mode: self,
            auto: Arc::new(BbrConfig::default()).build(now, mtu),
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
    auto: Box<dyn Controller>,
    epoch: Instant,
    counts: [Counts; 5],
    delivery: f64,
    rtt: Duration,
    mtu: u16,
}

impl Negotiated {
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
        if self.mode.get() == 0 {
            self.auto.on_sent(now, bytes, last);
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
        if self.mode.get() == 0 {
            self.auto.on_ack(now, sent, bytes, limited, rtt);
        } else {
            self.slot(now).ack += 1;
        }
    }

    fn on_packet_lost(&mut self, now: Instant, bytes: u16, number: u64, space: SpaceId) {
        if self.mode.get() == 0 {
            self.auto.on_packet_lost(now, bytes, number, space);
        } else {
            self.slot(now).lost += 1;
        }
    }

    fn on_end_acks(&mut self, now: Instant, flight: u64, limited: bool, largest: Option<u64>) {
        if self.mode.get() == 0 {
            self.auto.on_end_acks(now, flight, limited, largest);
        } else {
            self.update_delivery(now);
        }
    }

    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        if self.mode.get() == 0 {
            self.auto.on_congestion_event(now, sent, persistent, lost);
        } else {
            self.update_delivery(now);
        }
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu;
        self.auto.on_mtu_update(mtu);
    }

    fn window(&self) -> u64 {
        if self.mode.get() == 0 {
            return self.auto.window();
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
        if self.mode.get() == 0 {
            return self.auto.metrics();
        }
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacer_rate = Some(self.paced_rate());
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            mode: self.mode.clone(),
            auto: self.auto.clone_box(),
            epoch: self.epoch,
            counts: self.counts,
            delivery: self.delivery,
            rtt: self.rtt,
            mtu: self.mtu,
        })
    }
    fn initial_window(&self) -> u64 {
        self.auto.initial_window()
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
        let rate = Arc::new(Rate::default());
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
