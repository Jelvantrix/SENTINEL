//! Domain Generation Algorithm (DGA) detection — statistical and entropy analysis.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DgaScore {
    pub domain: String,
    pub score: f64,
    pub entropy: f64,
    pub consonant_ratio: f64,
    pub digit_ratio: f64,
    pub length: usize,
    pub is_likely_dga: bool,
    pub family: Option<DgaFamily>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DgaFamily { Conficker, Necurs, Suppobox, Banjori, Tinba, Ramnit, Unknown }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainEntropyProfile {
    pub domain: String,
    pub shannon_entropy: f64,
    pub char_frequency: HashMap<char, f64>,
    pub bigram_entropy: f64,
    pub vowel_ratio: f64,
    pub max_consonant_run: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelingIndicator {
    pub domain: String,
    pub indicator_type: TunnelingType,
    pub confidence: f64,
    pub query_count: usize,
    pub avg_subdomain_length: f64,
    pub unique_subdomains: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TunnelingType { HighEntropy, HighFrequency, LongSubdomains, EncodedData }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsQuery {
    pub domain: String,
    pub query_type: String,
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

pub struct DgaDetector {
    threshold: f64,
}

impl DgaDetector {
    pub fn new() -> Self { Self { threshold: 0.6 } }

    pub fn with_threshold(mut self, threshold: f64) -> Self { self.threshold = threshold; self }

    /// Score a domain for DGA likelihood.
    pub fn score_domain(&self, domain: &str) -> DgaScore {
        let sld = extract_sld(domain);
        let entropy = shannon_entropy(&sld);
        let consonant_ratio = consonant_ratio_calc(&sld);
        let digit_ratio = digit_ratio_calc(&sld);
        let len = sld.len();

        let mut score = 0.0;
        if entropy > 3.5 { score += 0.3; }
        if consonant_ratio > 0.7 { score += 0.2; }
        if digit_ratio > 0.3 { score += 0.15; }
        if len > 15 { score += 0.15; }
        if len > 25 { score += 0.1; }
        if !has_vowel_consonant_pattern(&sld) { score += 0.1; }

        let score = f64::min(score, 1.0);

        DgaScore {
            domain: domain.to_string(),
            score,
            entropy,
            consonant_ratio,
            digit_ratio,
            length: len,
            is_likely_dga: score >= self.threshold,
            family: if score >= self.threshold { Some(DgaFamily::Unknown) } else { None },
        }
    }

    /// Compute entropy profile for a domain.
    pub fn entropy_analysis(&self, domain: &str) -> DomainEntropyProfile {
        let sld = extract_sld(domain);
        let mut freq: HashMap<char, f64> = HashMap::new();
        let len = sld.len() as f64;
        for c in sld.chars() {
            *freq.entry(c).or_insert(0.0) += 1.0 / len;
        }

        let vowels: f64 = sld.chars().filter(|c| "aeiou".contains(*c)).count() as f64;
        let max_cons = max_consonant_run(&sld);

        DomainEntropyProfile {
            domain: domain.to_string(),
            shannon_entropy: shannon_entropy(&sld),
            char_frequency: freq,
            bigram_entropy: bigram_entropy(&sld),
            vowel_ratio: vowels / len.max(1.0),
            max_consonant_run: max_cons,
        }
    }

    /// Detect DNS tunneling from query patterns.
    pub fn detect_dns_tunneling(&self, queries: &[DnsQuery]) -> Vec<TunnelingIndicator> {
        let mut domain_stats: HashMap<String, Vec<&DnsQuery>> = HashMap::new();
        for q in queries {
            let base = extract_base_domain(&q.domain);
            domain_stats.entry(base).or_default().push(q);
        }

        let mut indicators = Vec::new();
        for (base_domain, domain_queries) in &domain_stats {
            let unique_subs: std::collections::HashSet<&str> = domain_queries.iter()
                .filter_map(|q| q.domain.strip_suffix(base_domain.as_str()))
                .map(|s| s.trim_end_matches('.'))
                .collect();

            let avg_sub_len = if unique_subs.is_empty() { 0.0 } else {
                unique_subs.iter().map(|s| s.len()).sum::<usize>() as f64 / unique_subs.len() as f64
            };

            if unique_subs.len() > 50 && avg_sub_len > 20.0 {
                indicators.push(TunnelingIndicator {
                    domain: base_domain.clone(),
                    indicator_type: TunnelingType::HighEntropy,
                    confidence: 0.8,
                    query_count: domain_queries.len(),
                    avg_subdomain_length: avg_sub_len,
                    unique_subdomains: unique_subs.len(),
                });
            } else if domain_queries.len() > 100 && unique_subs.len() > 30 {
                indicators.push(TunnelingIndicator {
                    domain: base_domain.clone(),
                    indicator_type: TunnelingType::HighFrequency,
                    confidence: 0.6,
                    query_count: domain_queries.len(),
                    avg_subdomain_length: avg_sub_len,
                    unique_subdomains: unique_subs.len(),
                });
            }
        }
        indicators
    }
}

impl Default for DgaDetector {
    fn default() -> Self { Self::new() }
}

fn extract_sld(domain: &str) -> String {
    let parts: Vec<&str> = domain.split('.').collect();
    if parts.len() >= 2 { parts[parts.len() - 2].to_lowercase() }
    else { domain.to_lowercase() }
}

fn extract_base_domain(domain: &str) -> String {
    let parts: Vec<&str> = domain.split('.').collect();
    if parts.len() >= 2 { format!("{}.{}", parts[parts.len()-2], parts[parts.len()-1]) }
    else { domain.to_string() }
}

fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() { return 0.0; }
    let mut freq = [0u32; 256];
    for b in s.bytes() { freq[b as usize] += 1; }
    let len = s.len() as f64;
    freq.iter().filter(|&&f| f > 0).map(|&f| {
        let p = f as f64 / len;
        -p * p.log2()
    }).sum()
}

fn bigram_entropy(s: &str) -> f64 {
    if s.len() < 2 { return 0.0; }
    let mut freq: HashMap<(u8, u8), u32> = HashMap::new();
    let bytes = s.as_bytes();
    for w in bytes.windows(2) { *freq.entry((w[0], w[1])).or_insert(0) += 1; }
    let total = (s.len() - 1) as f64;
    freq.values().map(|&f| {
        let p = f as f64 / total;
        -p * p.log2()
    }).sum()
}

fn consonant_ratio_calc(s: &str) -> f64 {
    if s.is_empty() { return 0.0; }
    let consonants = s.chars().filter(|c| c.is_ascii_alphabetic() && !"aeiou".contains(*c)).count();
    consonants as f64 / s.len() as f64
}

fn digit_ratio_calc(s: &str) -> f64 {
    if s.is_empty() { return 0.0; }
    let digits = s.chars().filter(|c| c.is_ascii_digit()).count();
    digits as f64 / s.len() as f64
}

fn has_vowel_consonant_pattern(s: &str) -> bool {
    let mut has_vowel = false;
    let mut has_consonant = false;
    for c in s.chars() {
        if "aeiou".contains(c) { has_vowel = true; }
        else if c.is_ascii_alphabetic() { has_consonant = true; }
    }
    has_vowel && has_consonant
}

fn max_consonant_run(s: &str) -> usize {
    let mut max_run = 0;
    let mut current = 0;
    for c in s.chars() {
        if c.is_ascii_alphabetic() && !"aeiou".contains(c) {
            current += 1;
            max_run = max_run.max(current);
        } else { current = 0; }
    }
    max_run
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dga_detection() {
        let detector = DgaDetector::new();
        let legit = detector.score_domain("google.com");
        assert!(!legit.is_likely_dga);

        let dga = detector.score_domain("xkjhdsf7832hkjdfg.com");
        assert!(dga.score > legit.score);
    }

    #[test]
    fn test_entropy_analysis() {
        let detector = DgaDetector::new();
        let profile = detector.entropy_analysis("aaaaaa.com");
        assert!(profile.shannon_entropy < 1.0);

        let profile = detector.entropy_analysis("ab3kx9qz.com");
        assert!(profile.shannon_entropy > 2.0);
    }

    #[test]
    fn test_extract_sld() {
        assert_eq!(extract_sld("www.example.com"), "example");
        assert_eq!(extract_sld("sub.domain.co.uk"), "co");
    }
}
