use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EProcessCertificate {
    pub sample_count: usize,
    pub empirical_mean: f64,
    pub empirical_variance: f64,
    pub mdl_bits: f64,
    pub anytime_eb_lcb: f64,
    pub certified_lcb: f64,
    pub alpha: f64,
    pub min_gain_threshold: f64,
    pub admitted: bool,
    pub reason: String,
}

pub fn elias_gamma_bits(n: usize) -> f64 {
    let k = n.max(1) as f64;
    2.0 * k.log2().floor() + 1.0
}

const MAX_BET: f64 = 0.375;

fn peak_log_wealth(paired_gains: &[f64], null_mean: f64) -> f64 {
    let (mut log_wealth, mut peak) = (0.0_f64, 0.0_f64);
    let (mut sum, mut sum_sq) = (0.0_f64, 0.25_f64);
    for (i, &gain) in paired_gains.iter().enumerate() {
        let seen = (i + 1) as f64;
        let mean = sum / seen;
        let variance = (sum_sq / seen - mean * mean).max(1e-4);
        let bet = (2.0 * std::f64::consts::LN_2 / (variance * seen * (seen + 2.0).ln()))
            .sqrt()
            .min(MAX_BET);
        log_wealth += (bet * (gain - null_mean)).ln_1p();
        peak = peak.max(log_wealth);
        sum += gain;
        sum_sq += gain * gain;
    }
    peak
}

pub fn evaluate_candidate(
    patch_bytes: usize,
    paired_gains: &[f64],
    alpha: f64,
    min_gain_threshold: f64,
) -> EProcessCertificate {
    let n = paired_gains.len();
    let in_range = |x: &f64| (-1.0..=1.0).contains(x);
    if n == 0
        || alpha <= 0.0
        || alpha >= 1.0
        || !in_range(&min_gain_threshold)
        || !paired_gains.iter().all(in_range)
    {
        return EProcessCertificate {
            sample_count: n,
            empirical_mean: 0.0,
            empirical_variance: 0.0,
            mdl_bits: elias_gamma_bits(patch_bytes),
            anytime_eb_lcb: -1.0,
            certified_lcb: -1.0,
            alpha,
            min_gain_threshold,
            admitted: false,
            reason: "fail-closed: need alpha in (0, 1) and a nonempty holdout with gains and gate in [-1, 1]".to_string(),
        };
    }

    let nf = n as f64;
    let mean = paired_gains.iter().sum::<f64>() / nf;
    let var = paired_gains.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / nf;

    let mdl_bits = elias_gamma_bits(patch_bytes) + ((patch_bytes as f64).max(1.0)).log2();
    let log_threshold = (1.0 / alpha).ln() + mdl_bits * std::f64::consts::LN_2;

    let (mut lo, mut hi) = (-1.0_f64, 1.0_f64);
    while hi - lo > 1e-6 {
        let mid = 0.5 * (lo + hi);
        if peak_log_wealth(paired_gains, mid) >= log_threshold {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let anytime_eb_lcb = lo;
    let mdl_tax = (mdl_bits / (nf * 64.0)).min(0.25);
    let certified_lcb = anytime_eb_lcb - mdl_tax;
    let admitted = certified_lcb >= min_gain_threshold;

    let reason = if admitted {
        format!(
            "ADMITTED: certified anytime EB+MDL LCB ({certified_lcb:.4}) >= gate ({min_gain_threshold:.4})"
        )
    } else {
        format!(
            "REJECTED: certified LCB ({certified_lcb:.4}) < gate ({min_gain_threshold:.4}); mean={mean:.4}, mdl_bits={mdl_bits:.1}"
        )
    };

    EProcessCertificate {
        sample_count: n,
        empirical_mean: mean,
        empirical_variance: var,
        mdl_bits,
        anytime_eb_lcb,
        certified_lcb,
        alpha,
        min_gain_threshold,
        admitted,
        reason,
    }
}
