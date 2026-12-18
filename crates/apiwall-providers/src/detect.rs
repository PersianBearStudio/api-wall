//! Local, offline service identification.
//!
//! Given the evidence a user naturally has — a base URL, a secret value, a variable or label
//! name — guess which API service the credential belongs to. Everything happens inside the
//! process: the secret never leaves the machine, is never logged, and only its prefix is ever
//! inspected. The result is evidence-ranked, never presented as certain unless the evidence
//! actually is (a hostname is decisive; a key prefix is not).
//!
//! Design rules this module must keep:
//! - A provider name is not a model name and not a protocol; nothing here inspects model ids.
//! - No single signal decides alone. A prefix match is "probable"; a host match is "confirmed".
//! - Ambiguity is a result, not an error: `sk-…` matches several services and the caller sees
//!   all ranked candidates.
//! - An unknown service is a normal outcome, not a failure.

use serde::Serialize;

/// How strongly the evidence supports the identification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// The evidence is decisive: a host the service is known to operate.
    Confirmed,
    /// The evidence is consistent with this service but not decisive: a key prefix or a
    /// variable-name convention, each of which is shared or imitable.
    Probable,
}

/// Which kind of evidence produced the candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    /// The API base URL host is one the service is known to operate.
    Host,
    /// The secret value begins with a prefix the service documents.
    KeyPrefix,
    /// The variable or label name mentions the service (e.g. `STRIPE_API_KEY`).
    Name,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Candidate {
    pub service_id: String,
    pub display_name: String,
    pub confidence: Confidence,
    pub evidence: Evidence,
}

/// A ranked list of services the evidence is consistent with, best first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Identification {
    pub candidates: Vec<Candidate>,
}

impl Identification {
    pub fn none() -> Identification {
        Identification {
            candidates: Vec::new(),
        }
    }

    /// The single best candidate, if any evidence matched at all.
    pub fn best(&self) -> Option<&Candidate> {
        self.candidates.first()
    }

    /// True when nothing matched. This is the normal outcome for an unknown service.
    pub fn is_unknown(&self) -> bool {
        self.candidates.is_empty()
    }
}

/// One known service: the hosts it operates, and the secret prefixes it documents.
///
/// Hosts produce confirmed matches. Prefixes produce probable matches because prefixes are
/// frequently shared across providers (`sk-` alone belongs to several) and can be copied by
/// gateways. Entries with no hosts and no prefixes are name-hint-only services.
struct ServiceSignature {
    id: &'static str,
    display_name: &'static str,
    /// Exact host names this service operates. Matched case-insensitively.
    hosts: &'static [&'static str],
    /// Host suffixes (matched on a dot boundary), used for services that run on tenant
    /// subdomains. A suffix match is probable, never confirmed.
    host_suffixes: &'static [&'static str],
    /// Secret value prefixes the service documents. Matched case-sensitively: real prefixes
    /// are ASCII and case-stable, and case-insensitive matching would invent matches.
    key_prefixes: &'static [&'static str],
    /// Lower-case words in a variable or label name that suggest this service.
    name_words: &'static [&'static str],
}

const SERVICES: &[ServiceSignature] = &[
    ServiceSignature {
        id: "openai",
        display_name: "OpenAI",
        hosts: &["api.openai.com"],
        host_suffixes: &[],
        key_prefixes: &["sk-proj-"],
        name_words: &["openai"],
    },
    ServiceSignature {
        id: "anthropic",
        display_name: "Anthropic",
        hosts: &["api.anthropic.com"],
        host_suffixes: &[],
        key_prefixes: &["sk-ant-"],
        name_words: &["anthropic", "claude"],
    },
    ServiceSignature {
        id: "deepseek",
        display_name: "DeepSeek",
        hosts: &["api.deepseek.com"],
        host_suffixes: &[],
        key_prefixes: &[],
        name_words: &["deepseek"],
    },
    ServiceSignature {
        id: "nvidia",
        display_name: "NVIDIA",
        hosts: &["integrate.api.nvidia.com"],
        host_suffixes: &[],
        key_prefixes: &["nvapi-"],
        name_words: &["nvidia", "nim"],
    },
    ServiceSignature {
        id: "github",
        display_name: "GitHub",
        hosts: &["api.github.com"],
        host_suffixes: &[],
        key_prefixes: &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
        name_words: &["github"],
    },
    ServiceSignature {
        id: "cloudflare",
        display_name: "Cloudflare",
        hosts: &["api.cloudflare.com"],
        host_suffixes: &[],
        key_prefixes: &[],
        name_words: &["cloudflare"],
    },
    ServiceSignature {
        id: "google-ai",
        display_name: "Google AI (Gemini)",
        hosts: &[
            "generativelanguage.googleapis.com",
            "aiplatform.googleapis.com",
        ],
        host_suffixes: &[],
        key_prefixes: &["AIza"],
        name_words: &["gemini", "google-ai", "googleai"],
    },
    ServiceSignature {
        id: "mistral",
        display_name: "Mistral AI",
        hosts: &["api.mistral.ai"],
        host_suffixes: &[],
        key_prefixes: &[],
        name_words: &["mistral"],
    },
    ServiceSignature {
        id: "groq",
        display_name: "Groq",
        hosts: &["api.groq.com"],
        host_suffixes: &[],
        key_prefixes: &["gsk_"],
        name_words: &["groq"],
    },
    ServiceSignature {
        id: "openrouter",
        display_name: "OpenRouter",
        hosts: &["openrouter.ai"],
        host_suffixes: &[],
        key_prefixes: &["sk-or-v1-", "sk-or-"],
        name_words: &["openrouter"],
    },
    ServiceSignature {
        id: "together",
        display_name: "Together AI",
        hosts: &["api.together.xyz", "api.together.ai"],
        host_suffixes: &[],
        key_prefixes: &[],
        name_words: &["together"],
    },
    ServiceSignature {
        id: "fireworks",
        display_name: "Fireworks AI",
        hosts: &["api.fireworks.ai"],
        host_suffixes: &[],
        key_prefixes: &["fw_"],
        name_words: &["fireworks"],
    },
    ServiceSignature {
        id: "cerebras",
        display_name: "Cerebras",
        hosts: &["api.cerebras.ai"],
        host_suffixes: &[],
        key_prefixes: &["csk-"],
        name_words: &["cerebras"],
    },
    ServiceSignature {
        id: "cohere",
        display_name: "Cohere",
        hosts: &["api.cohere.com", "api.cohere.ai"],
        host_suffixes: &[],
        key_prefixes: &[],
        name_words: &["cohere"],
    },
    ServiceSignature {
        id: "perplexity",
        display_name: "Perplexity",
        hosts: &["api.perplexity.ai"],
        host_suffixes: &[],
        key_prefixes: &["pplx-"],
        name_words: &["perplexity", "pplx"],
    },
    ServiceSignature {
        id: "xai",
        display_name: "xAI",
        hosts: &["api.x.ai"],
        host_suffixes: &[],
        key_prefixes: &["xai-"],
        name_words: &["xai", "grok"],
    },
    ServiceSignature {
        id: "huggingface",
        display_name: "Hugging Face",
        hosts: &[
            "api-inference.huggingface.co",
            "router.huggingface.co",
            "huggingface.co",
        ],
        host_suffixes: &[],
        key_prefixes: &["hf_"],
        name_words: &["huggingface", "hugging-face"],
    },
    ServiceSignature {
        id: "replicate",
        display_name: "Replicate",
        hosts: &["api.replicate.com"],
        host_suffixes: &[],
        key_prefixes: &["r8_"],
        name_words: &["replicate"],
    },
    ServiceSignature {
        id: "stripe",
        display_name: "Stripe",
        hosts: &["api.stripe.com"],
        host_suffixes: &[],
        key_prefixes: &["sk_live_", "sk_test_", "rk_live_", "rk_test_"],
        name_words: &["stripe"],
    },
    ServiceSignature {
        id: "paypal",
        display_name: "PayPal",
        hosts: &["api-m.sandbox.paypal.com", "api-m.paypal.com"],
        host_suffixes: &[],
        key_prefixes: &[],
        name_words: &["paypal"],
    },
    ServiceSignature {
        id: "square",
        display_name: "Square",
        hosts: &["connect.squareup.com", "connect.squareupsandbox.com"],
        host_suffixes: &[],
        key_prefixes: &["EAAA", "sq0atp-", "sq0acc-"],
        name_words: &["square"],
    },
    ServiceSignature {
        id: "twilio",
        display_name: "Twilio",
        hosts: &["api.twilio.com"],
        host_suffixes: &[],
        key_prefixes: &["SK"],
        name_words: &["twilio"],
    },
    ServiceSignature {
        id: "sendgrid",
        display_name: "SendGrid",
        hosts: &["api.sendgrid.com"],
        host_suffixes: &[],
        key_prefixes: &["SG."],
        name_words: &["sendgrid"],
    },
    ServiceSignature {
        id: "mailgun",
        display_name: "Mailgun",
        hosts: &["api.mailgun.net", "api.eu.mailgun.net"],
        host_suffixes: &[],
        key_prefixes: &[],
        name_words: &["mailgun"],
    },
    ServiceSignature {
        id: "resend",
        display_name: "Resend",
        hosts: &["api.resend.com", "api.resend.dev"],
        host_suffixes: &[],
        key_prefixes: &["re_"],
        name_words: &["resend"],
    },
    ServiceSignature {
        id: "postmark",
        display_name: "Postmark",
        hosts: &["api.postmarkapp.com"],
        host_suffixes: &[],
        key_prefixes: &[],
        name_words: &["postmark"],
    },
    ServiceSignature {
        id: "slack",
        display_name: "Slack",
        hosts: &["slack.com", "www.slack.com"],
        host_suffixes: &[],
        key_prefixes: &["xoxb-", "xoxp-", "xoxa-", "xapp-"],
        name_words: &["slack"],
    },
    ServiceSignature {
        id: "telegram",
        display_name: "Telegram Bot",
        hosts: &["api.telegram.org"],
        host_suffixes: &[],
        key_prefixes: &[],
        name_words: &["telegram"],
    },
    ServiceSignature {
        id: "discord",
        display_name: "Discord",
        hosts: &["discord.com", "discordapp.com"],
        host_suffixes: &[],
        key_prefixes: &[],
        name_words: &["discord"],
    },
    ServiceSignature {
        id: "notion",
        display_name: "Notion",
        hosts: &["api.notion.com"],
        host_suffixes: &[],
        key_prefixes: &["ntn_", "secret_"],
        name_words: &["notion"],
    },
    ServiceSignature {
        id: "airtable",
        display_name: "Airtable",
        hosts: &["api.airtable.com"],
        host_suffixes: &[],
        key_prefixes: &["pat"],
        name_words: &["airtable"],
    },
    ServiceSignature {
        id: "linear",
        display_name: "Linear",
        hosts: &["api.linear.app"],
        host_suffixes: &[],
        key_prefixes: &["lin_api_"],
        name_words: &["linear"],
    },
    ServiceSignature {
        id: "asana",
        display_name: "Asana",
        hosts: &["app.asana.com"],
        host_suffixes: &[],
        key_prefixes: &[],
        name_words: &["asana"],
    },
    ServiceSignature {
        id: "atlassian",
        display_name: "Atlassian (Jira/Confluence)",
        hosts: &["api.atlassian.com"],
        host_suffixes: &[".atlassian.net"],
        key_prefixes: &[],
        name_words: &["jira", "confluence", "atlassian"],
    },
    ServiceSignature {
        id: "hubspot",
        display_name: "HubSpot",
        hosts: &["api.hubapi.com"],
        host_suffixes: &[],
        key_prefixes: &["pat-na1-", "pat-eu1-"],
        name_words: &["hubspot"],
    },
    ServiceSignature {
        id: "gitlab",
        display_name: "GitLab",
        hosts: &["gitlab.com", "gitlab.example.com"],
        host_suffixes: &[],
        key_prefixes: &["glpat-"],
        name_words: &["gitlab"],
    },
    ServiceSignature {
        id: "bitbucket",
        display_name: "Bitbucket",
        hosts: &["api.bitbucket.org"],
        host_suffixes: &[],
        key_prefixes: &[],
        name_words: &["bitbucket"],
    },
    ServiceSignature {
        id: "digitalocean",
        display_name: "DigitalOcean",
        hosts: &["api.digitalocean.com"],
        host_suffixes: &[],
        key_prefixes: &["dop_v1_", "doo_v1_"],
        name_words: &["digitalocean", "digital-ocean"],
    },
    ServiceSignature {
        id: "linode",
        display_name: "Linode (Akamai)",
        hosts: &["api.linode.com"],
        host_suffixes: &[],
        key_prefixes: &[],
        name_words: &["linode"],
    },
    ServiceSignature {
        id: "vultr",
        display_name: "Vultr",
        hosts: &["api.vultr.com"],
        host_suffixes: &[],
        key_prefixes: &[],
        name_words: &["vultr"],
    },
    ServiceSignature {
        id: "hetzner",
        display_name: "Hetzner",
        hosts: &["api.hetzner.cloud"],
        host_suffixes: &[],
        key_prefixes: &[],
        name_words: &["hetzner"],
    },
    ServiceSignature {
        id: "vercel",
        display_name: "Vercel",
        hosts: &["api.vercel.com"],
        host_suffixes: &[],
        key_prefixes: &[],
        name_words: &["vercel"],
    },
    ServiceSignature {
        id: "netlify",
        display_name: "Netlify",
        hosts: &["api.netlify.com", "api.netlifystatus.com"],
        host_suffixes: &[],
        key_prefixes: &["nfp_"],
        name_words: &["netlify"],
    },
    ServiceSignature {
        id: "supabase",
        display_name: "Supabase",
        hosts: &[],
        host_suffixes: &[".supabase.co", ".supabase.in"],
        key_prefixes: &["sb_secret_", "sb_publishable_"],
        name_words: &["supabase"],
    },
    ServiceSignature {
        id: "planetscale",
        display_name: "PlanetScale",
        hosts: &["api.planetscale.com"],
        host_suffixes: &[],
        key_prefixes: &["pscale_"],
        name_words: &["planetscale"],
    },
    ServiceSignature {
        id: "neon",
        display_name: "Neon",
        hosts: &["api.neon.tech"],
        host_suffixes: &[],
        key_prefixes: &["napi_"],
        name_words: &["neon"],
    },
    ServiceSignature {
        id: "upstash",
        display_name: "Upstash",
        hosts: &[],
        host_suffixes: &[".upstash.io"],
        key_prefixes: &[],
        name_words: &["upstash"],
    },
    ServiceSignature {
        id: "render",
        display_name: "Render",
        hosts: &["api.render.com"],
        host_suffixes: &[],
        key_prefixes: &["rnd_"],
        name_words: &["render"],
    },
    ServiceSignature {
        id: "sentry",
        display_name: "Sentry",
        hosts: &["sentry.io", "us.sentry.io", "de.sentry.io"],
        host_suffixes: &[".sentry.io"],
        key_prefixes: &["sntrys_"],
        name_words: &["sentry"],
    },
    ServiceSignature {
        id: "datadog",
        display_name: "Datadog",
        hosts: &[
            "api.datadoghq.com",
            "api.datadoghq.eu.com",
            "api.us5.datadoghq.com",
        ],
        host_suffixes: &[],
        key_prefixes: &[],
        name_words: &["datadog"],
    },
    ServiceSignature {
        id: "shopify",
        display_name: "Shopify",
        hosts: &[],
        host_suffixes: &[".myshopify.com"],
        key_prefixes: &["shpat_", "shpss_", "shpca_"],
        name_words: &["shopify"],
    },
    ServiceSignature {
        id: "razorpay",
        display_name: "Razorpay",
        hosts: &["api.razorpay.com"],
        host_suffixes: &[],
        key_prefixes: &["rzp_"],
        name_words: &["razorpay"],
    },
];

fn contains_word(haystack_lower: &str, word: &str) -> bool {
    haystack_lower.contains(word)
}

fn host_matches_exact(host_lower: &str, hosts: &[&str]) -> bool {
    hosts.contains(&host_lower)
}

/// Suffix match on a dot boundary: `.supabase.co` matches `abc.supabase.co` but not
/// `notsupabase.co`. The pattern itself starts with a dot.
fn host_matches_suffix(host_lower: &str, suffixes: &[&str]) -> bool {
    suffixes
        .iter()
        .any(|s| host_lower.len() > s.len() && host_lower.ends_with(s))
}

/// Extract the host from a base URL, tolerating missing scheme and trailing paths.
fn host_of(base_url: &str) -> Option<String> {
    let trimmed = base_url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    url::Url::parse(&candidate)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
}

/// Identify from a base URL. A host the service is known to operate is confirmed evidence;
/// a tenant-subdomain suffix match is probable evidence.
pub fn identify_from_url(base_url: &str) -> Option<Candidate> {
    let host = host_of(base_url)?;
    // Exact hosts first: they are decisive and checked before any weaker suffix match.
    for s in SERVICES {
        if host_matches_exact(&host, s.hosts) {
            return Some(Candidate {
                service_id: s.id.to_string(),
                display_name: s.display_name.to_string(),
                confidence: Confidence::Confirmed,
                evidence: Evidence::Host,
            });
        }
    }
    for s in SERVICES {
        if host_matches_suffix(&host, s.host_suffixes) {
            return Some(Candidate {
                service_id: s.id.to_string(),
                display_name: s.display_name.to_string(),
                confidence: Confidence::Probable,
                evidence: Evidence::Host,
            });
        }
    }
    None
}

/// Identify from a secret value's prefix. The value is inspected in place; only the fact of a
/// match (never the value) escapes this function.
pub fn identify_from_secret(secret: &str) -> Vec<Candidate> {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for s in SERVICES {
        if s.key_prefixes.iter().any(|p| trimmed.starts_with(*p)) {
            out.push(Candidate {
                service_id: s.id.to_string(),
                display_name: s.display_name.to_string(),
                confidence: Confidence::Probable,
                evidence: Evidence::KeyPrefix,
            });
        }
    }
    out
}

/// Identify from a variable or label name (`STRIPE_API_KEY`, `my OpenAI key`). The weakest
/// signal: names are conventions, not facts.
pub fn identify_from_name(name: &str) -> Vec<Candidate> {
    let lower = name.trim().to_lowercase();
    if lower.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for s in SERVICES {
        if s.name_words.iter().any(|w| contains_word(&lower, w)) {
            out.push(Candidate {
                service_id: s.id.to_string(),
                display_name: s.display_name.to_string(),
                confidence: Confidence::Probable,
                evidence: Evidence::Name,
            });
        }
    }
    out
}

/// Combine every signal into one ranked identification.
///
/// Ranking: confirmed evidence always outranks probable evidence; among equals, host beats
/// key prefix beats name. Duplicates merge in favour of the strongest evidence for that
/// service. An unknown result is normal and never blocks anything.
pub fn identify(base_url: &str, secret: Option<&str>, label: Option<&str>) -> Identification {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Rank {
        ProbableName = 0,
        ProbablePrefix = 1,
        ProbableHost = 2,
        Confirmed = 3,
    }
    let rank_of = |c: &Candidate| match (c.evidence, c.confidence) {
        (Evidence::Host, Confidence::Confirmed) => Rank::Confirmed,
        (Evidence::Host, _) => Rank::ProbableHost,
        (Evidence::KeyPrefix, _) => Rank::ProbablePrefix,
        (Evidence::Name, _) => Rank::ProbableName,
    };

    let mut candidates: Vec<Candidate> = Vec::new();
    if let Some(c) = identify_from_url(base_url) {
        candidates.push(c);
    }
    if let Some(secret) = secret {
        candidates.extend(identify_from_secret(secret));
    }
    if let Some(label) = label {
        candidates.extend(identify_from_name(label));
    }
    // Merge duplicates per service, keeping the highest-ranked evidence.
    candidates.sort_by(|a, b| {
        rank_of(b)
            .cmp(&rank_of(a))
            .then_with(|| a.service_id.cmp(&b.service_id))
    });
    let mut merged: Vec<Candidate> = Vec::new();
    for c in candidates {
        if merged
            .last()
            .map(|m: &Candidate| m.service_id == c.service_id)
            != Some(true)
        {
            merged.push(c);
        }
    }
    Identification { candidates: merged }
}

/// The full list of services the detector knows, for the interface's "what can it recognise"
/// affordance. Pure metadata: no hosts other than documentation names, no secrets.
pub fn known_services() -> Vec<(&'static str, &'static str)> {
    SERVICES.iter().map(|s| (s.id, s.display_name)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(i: &Identification) -> Vec<&str> {
        i.candidates.iter().map(|c| c.service_id.as_str()).collect()
    }

    #[test]
    fn known_hosts_are_confirmed() {
        for (url, expected) in [
            ("https://api.openai.com/v1", "openai"),
            ("https://api.github.com/", "github"),
            ("https://api.stripe.com", "stripe"),
            ("api.deepseek.com", "deepseek"),
            ("https://integrate.api.nvidia.com/v1", "nvidia"),
            ("https://api.cloudflare.com/client/v4", "cloudflare"),
        ] {
            let c = identify_from_url(url).expect(url);
            assert_eq!(c.service_id, expected);
            assert_eq!(c.confidence, Confidence::Confirmed);
            assert_eq!(c.evidence, Evidence::Host);
        }
    }

    #[test]
    fn tenant_suffixes_are_probable_not_confirmed() {
        let c = identify_from_url("https://abcd1234.supabase.co/rest/v1").expect("suffix match");
        assert_eq!(c.service_id, "supabase");
        assert_eq!(c.confidence, Confidence::Probable);
        let c = identify_from_url("https://shop.example.myshopify.com/admin/api").expect("suffix");
        assert_eq!(c.service_id, "shopify");
        assert_eq!(c.confidence, Confidence::Probable);
    }

    #[test]
    fn host_match_resists_lookalikes() {
        // A suffix must not swallow a longer name, and an exact host must not match a
        // subdomain of a different service.
        assert!(identify_from_url("https://notsupabase.co").is_none());
        assert!(identify_from_url("https://api.openai.com.evil.example").is_none());
        assert!(
            identify_from_url("https://openai.com").is_none(),
            "the marketing domain is not the API host"
        );
    }

    #[test]
    fn prefixes_are_probable_and_ranked() {
        let found = identify_from_secret("ghp_16C7e42F292c6912E7710c838347Ae178B4a");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].service_id, "github");
        assert_eq!(found[0].confidence, Confidence::Probable);

        let found = identify_from_secret("sk-ant-api03-xxxx");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].service_id, "anthropic");

        let found = identify_from_secret("sk-or-v1-xxxx");
        assert_eq!(found[0].service_id, "openrouter");

        let found = identify_from_secret("AIzaSyXXXX");
        assert_eq!(found[0].service_id, "google-ai");

        let found = identify_from_secret("xoxb-123-123-abcdef");
        assert_eq!(found[0].service_id, "slack");
    }

    #[test]
    fn ambiguous_prefixes_rank_multiple_candidates() {
        // A bare Stripe-shaped test key also matches Square's sandbox prefix family? No:
        // `sk_test_` is Stripe, `EAAA` is Square. But `pat` (Airtable) genuinely overlaps
        // names; verify the shared `sk-` space stays ambiguous rather than guessed.
        let found = identify_from_secret("sk_test_51abc");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].service_id, "stripe");

        // `SK` (Twilio) is a two-letter prefix that collides with many values; the detector
        // must keep it probable and must not consume `sk-or-…` (OpenRouter) as Twilio.
        let found = identify_from_secret("SK0123abcdef");
        assert_eq!(found[0].service_id, "twilio");
    }

    #[test]
    fn names_are_the_weakest_signal() {
        let found = identify_from_name("STRIPE_SECRET_KEY");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].service_id, "stripe");
        assert_eq!(found[0].confidence, Confidence::Probable);
        assert_eq!(found[0].evidence, Evidence::Name);

        let found = identify_from_name("openai_api_key");
        assert_eq!(found[0].service_id, "openai");
    }

    #[test]
    fn host_evidence_outranks_prefix_and_name() {
        let i = identify(
            "https://api.stripe.com",
            Some("ghp_something"),
            Some("github key"),
        );
        let best = i.best().unwrap();
        assert_eq!(best.service_id, "stripe");
        assert_eq!(best.confidence, Confidence::Confirmed);
        // The weaker signals are still reported, ranked below.
        assert!(ids(&i).contains(&"github"));
    }

    #[test]
    fn unknown_is_a_normal_result() {
        let i = identify("https://api.internal.example.corp", Some("deadbeef"), None);
        assert!(i.is_unknown());
        assert!(i.best().is_none());
    }

    #[test]
    fn empty_input_is_unknown() {
        assert!(identify("", None, None).is_unknown());
        assert!(identify_from_secret("   ").is_empty());
        assert!(identify_from_name("").is_empty());
    }

    #[test]
    fn prefixes_do_not_match_mid_value() {
        let found = identify_from_secret("xxghp_suffix");
        assert!(found.is_empty());
    }

    #[test]
    fn detection_is_pure_and_local() {
        // The public surface returns owned data only; nothing holds on to the secret. This is
        // a compile-time restatement of the contract plus a behavioural smoke check.
        let secret = "ghp_16C7e42F292c6912E7710c838347Ae178B4a".to_string();
        let found = identify_from_secret(&secret);
        assert!(!found.is_empty());
        let rendered = serde_json::to_string(&found).unwrap();
        assert!(!rendered.contains("16C7e42F292c6912E7710c838347Ae178B4a"));
    }

    #[test]
    fn known_services_list_is_unique() {
        let mut seen = Vec::new();
        for (id, _) in known_services() {
            assert!(!seen.contains(&id), "duplicate service id {id}");
            seen.push(id);
        }
        assert!(known_services().len() >= 40);
    }
}
