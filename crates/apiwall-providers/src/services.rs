//! The catalogue of services API Wall recognises by name.
//!
//! Recognition is not adaptation. An adapter is code that knows how to talk to a service's
//! endpoints; recognition is only the ability to say "this credential belongs to Stripe" and
//! to give the entry a name, a category, and a canonical URL. A recognised service without an
//! adapter is fully storable and fully tagged — it simply cannot be validated or queried for
//! usage until someone writes its adapter.
//!
//! The catalogue is static metadata: no secrets, no endpoints beyond documentation URLs, and
//! nothing that requires network access. The ids here are kept in lock-step with the offline
//! detector in `detect.rs`; a test asserts the two lists name exactly the same services.

use serde::Serialize;

/// Coarse grouping used by the interface to organise the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceCategory {
    Ai,
    DevPlatform,
    Payments,
    Communication,
    Productivity,
    Infrastructure,
    Database,
    Monitoring,
    Commerce,
}

impl ServiceCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            ServiceCategory::Ai => "ai",
            ServiceCategory::DevPlatform => "dev_platform",
            ServiceCategory::Payments => "payments",
            ServiceCategory::Communication => "communication",
            ServiceCategory::Productivity => "productivity",
            ServiceCategory::Infrastructure => "infrastructure",
            ServiceCategory::Database => "database",
            ServiceCategory::Monitoring => "monitoring",
            ServiceCategory::Commerce => "commerce",
        }
    }

    /// Inverse of `as_str`. Unknown strings are a normal outcome: the interface may store a
    /// category value this build does not know (for example from a newer backup).
    pub fn parse(s: &str) -> Option<ServiceCategory> {
        match s {
            "ai" => Some(ServiceCategory::Ai),
            "dev_platform" => Some(ServiceCategory::DevPlatform),
            "payments" => Some(ServiceCategory::Payments),
            "communication" => Some(ServiceCategory::Communication),
            "productivity" => Some(ServiceCategory::Productivity),
            "infrastructure" => Some(ServiceCategory::Infrastructure),
            "database" => Some(ServiceCategory::Database),
            "monitoring" => Some(ServiceCategory::Monitoring),
            "commerce" => Some(ServiceCategory::Commerce),
            _ => None,
        }
    }
}

/// A service API Wall can name — but, unless an adapter exists for it, not talk to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecognizedService {
    /// Stable identifier, shared with the detector and used as the credential's service id.
    pub id: &'static str,
    pub display_name: &'static str,
    pub category: ServiceCategory,
    /// The service's primary API origin, where one fixed origin exists. Tenant-hosted
    /// services (Supabase, Upstash, Shopify) run on per-project subdomains and carry an
    /// empty string here rather than a made-up host.
    pub base_url: &'static str,
    pub docs_url: &'static str,
}

/// The recognised catalogue, grouped by category and ordered alphabetically within a group.
pub fn recognized() -> &'static [RecognizedService] {
    RECOGNIZED
}

/// Look up one recognised service by id.
pub fn find(id: &str) -> Option<&'static RecognizedService> {
    RECOGNIZED.iter().find(|s| s.id == id)
}

const RECOGNIZED: &[RecognizedService] = &[
    // -- AI and model providers --------------------------------------------------------
    RecognizedService {
        id: "openai",
        display_name: "OpenAI",
        category: ServiceCategory::Ai,
        base_url: "https://api.openai.com",
        docs_url: "https://platform.openai.com/docs/api-reference",
    },
    RecognizedService {
        id: "anthropic",
        display_name: "Anthropic",
        category: ServiceCategory::Ai,
        base_url: "https://api.anthropic.com",
        docs_url: "https://docs.anthropic.com",
    },
    RecognizedService {
        id: "cerebras",
        display_name: "Cerebras",
        category: ServiceCategory::Ai,
        base_url: "https://api.cerebras.ai",
        docs_url: "https://inference-docs.cerebras.ai",
    },
    RecognizedService {
        id: "cohere",
        display_name: "Cohere",
        category: ServiceCategory::Ai,
        base_url: "https://api.cohere.com",
        docs_url: "https://docs.cohere.com",
    },
    RecognizedService {
        id: "deepseek",
        display_name: "DeepSeek",
        category: ServiceCategory::Ai,
        base_url: "https://api.deepseek.com",
        docs_url: "https://api-docs.deepseek.com",
    },
    RecognizedService {
        id: "fireworks",
        display_name: "Fireworks AI",
        category: ServiceCategory::Ai,
        base_url: "https://api.fireworks.ai",
        docs_url: "https://docs.fireworks.ai",
    },
    RecognizedService {
        id: "google-ai",
        display_name: "Google AI (Gemini)",
        category: ServiceCategory::Ai,
        base_url: "https://generativelanguage.googleapis.com",
        docs_url: "https://ai.google.dev/docs",
    },
    RecognizedService {
        id: "groq",
        display_name: "Groq",
        category: ServiceCategory::Ai,
        base_url: "https://api.groq.com",
        docs_url: "https://console.groq.com/docs",
    },
    RecognizedService {
        id: "huggingface",
        display_name: "Hugging Face",
        category: ServiceCategory::Ai,
        base_url: "https://api-inference.huggingface.co",
        docs_url: "https://huggingface.co/docs",
    },
    RecognizedService {
        id: "mistral",
        display_name: "Mistral AI",
        category: ServiceCategory::Ai,
        base_url: "https://api.mistral.ai",
        docs_url: "https://docs.mistral.ai",
    },
    RecognizedService {
        id: "nvidia",
        display_name: "NVIDIA",
        category: ServiceCategory::Ai,
        base_url: "https://integrate.api.nvidia.com",
        docs_url: "https://docs.nvidia.com/nim",
    },
    RecognizedService {
        id: "openrouter",
        display_name: "OpenRouter",
        category: ServiceCategory::Ai,
        base_url: "https://openrouter.ai",
        docs_url: "https://openrouter.ai/docs",
    },
    RecognizedService {
        id: "perplexity",
        display_name: "Perplexity",
        category: ServiceCategory::Ai,
        base_url: "https://api.perplexity.ai",
        docs_url: "https://docs.perplexity.ai",
    },
    RecognizedService {
        id: "replicate",
        display_name: "Replicate",
        category: ServiceCategory::Ai,
        base_url: "https://api.replicate.com",
        docs_url: "https://replicate.com/docs",
    },
    RecognizedService {
        id: "together",
        display_name: "Together AI",
        category: ServiceCategory::Ai,
        base_url: "https://api.together.xyz",
        docs_url: "https://docs.together.ai",
    },
    RecognizedService {
        id: "xai",
        display_name: "xAI",
        category: ServiceCategory::Ai,
        base_url: "https://api.x.ai",
        docs_url: "https://docs.x.ai",
    },
    // -- Developer platforms -----------------------------------------------------------
    RecognizedService {
        id: "atlassian",
        display_name: "Atlassian (Jira/Confluence)",
        category: ServiceCategory::DevPlatform,
        base_url: "https://api.atlassian.com",
        docs_url: "https://developer.atlassian.com",
    },
    RecognizedService {
        id: "bitbucket",
        display_name: "Bitbucket",
        category: ServiceCategory::DevPlatform,
        base_url: "https://api.bitbucket.org",
        docs_url: "https://developer.atlassian.com/cloud/bitbucket",
    },
    RecognizedService {
        id: "github",
        display_name: "GitHub",
        category: ServiceCategory::DevPlatform,
        base_url: "https://api.github.com",
        docs_url: "https://docs.github.com/rest",
    },
    RecognizedService {
        id: "gitlab",
        display_name: "GitLab",
        category: ServiceCategory::DevPlatform,
        base_url: "https://gitlab.com",
        docs_url: "https://docs.gitlab.com/ee/api",
    },
    // -- Payments ----------------------------------------------------------------------
    RecognizedService {
        id: "paypal",
        display_name: "PayPal",
        category: ServiceCategory::Payments,
        base_url: "https://api-m.paypal.com",
        docs_url: "https://developer.paypal.com/api/rest",
    },
    RecognizedService {
        id: "razorpay",
        display_name: "Razorpay",
        category: ServiceCategory::Payments,
        base_url: "https://api.razorpay.com",
        docs_url: "https://razorpay.com/docs/api",
    },
    RecognizedService {
        id: "square",
        display_name: "Square",
        category: ServiceCategory::Payments,
        base_url: "https://connect.squareup.com",
        docs_url: "https://developer.squareup.com/docs",
    },
    RecognizedService {
        id: "stripe",
        display_name: "Stripe",
        category: ServiceCategory::Payments,
        base_url: "https://api.stripe.com",
        docs_url: "https://stripe.com/docs/api",
    },
    // -- Communication -----------------------------------------------------------------
    RecognizedService {
        id: "discord",
        display_name: "Discord",
        category: ServiceCategory::Communication,
        base_url: "https://discord.com",
        docs_url: "https://discord.com/developers/docs",
    },
    RecognizedService {
        id: "mailgun",
        display_name: "Mailgun",
        category: ServiceCategory::Communication,
        base_url: "https://api.mailgun.net",
        docs_url: "https://documentation.mailgun.com",
    },
    RecognizedService {
        id: "postmark",
        display_name: "Postmark",
        category: ServiceCategory::Communication,
        base_url: "https://api.postmarkapp.com",
        docs_url: "https://postmarkapp.com/developer",
    },
    RecognizedService {
        id: "resend",
        display_name: "Resend",
        category: ServiceCategory::Communication,
        base_url: "https://api.resend.com",
        docs_url: "https://resend.com/docs",
    },
    RecognizedService {
        id: "sendgrid",
        display_name: "SendGrid",
        category: ServiceCategory::Communication,
        base_url: "https://api.sendgrid.com",
        docs_url: "https://www.twilio.com/docs/sendgrid",
    },
    RecognizedService {
        id: "slack",
        display_name: "Slack",
        category: ServiceCategory::Communication,
        base_url: "https://slack.com",
        docs_url: "https://api.slack.com",
    },
    RecognizedService {
        id: "telegram",
        display_name: "Telegram Bot",
        category: ServiceCategory::Communication,
        base_url: "https://api.telegram.org",
        docs_url: "https://core.telegram.org/bots/api",
    },
    RecognizedService {
        id: "twilio",
        display_name: "Twilio",
        category: ServiceCategory::Communication,
        base_url: "https://api.twilio.com",
        docs_url: "https://www.twilio.com/docs",
    },
    // -- Productivity ------------------------------------------------------------------
    RecognizedService {
        id: "airtable",
        display_name: "Airtable",
        category: ServiceCategory::Productivity,
        base_url: "https://api.airtable.com",
        docs_url: "https://airtable.com/developers/web/api/introduction",
    },
    RecognizedService {
        id: "asana",
        display_name: "Asana",
        category: ServiceCategory::Productivity,
        base_url: "https://app.asana.com",
        docs_url: "https://developers.asana.com",
    },
    RecognizedService {
        id: "hubspot",
        display_name: "HubSpot",
        category: ServiceCategory::Productivity,
        base_url: "https://api.hubapi.com",
        docs_url: "https://developers.hubspot.com",
    },
    RecognizedService {
        id: "linear",
        display_name: "Linear",
        category: ServiceCategory::Productivity,
        base_url: "https://api.linear.app",
        docs_url: "https://developers.linear.app",
    },
    RecognizedService {
        id: "notion",
        display_name: "Notion",
        category: ServiceCategory::Productivity,
        base_url: "https://api.notion.com",
        docs_url: "https://developers.notion.com",
    },
    // -- Infrastructure ----------------------------------------------------------------
    RecognizedService {
        id: "cloudflare",
        display_name: "Cloudflare",
        category: ServiceCategory::Infrastructure,
        base_url: "https://api.cloudflare.com",
        docs_url: "https://developers.cloudflare.com/api",
    },
    RecognizedService {
        id: "digitalocean",
        display_name: "DigitalOcean",
        category: ServiceCategory::Infrastructure,
        base_url: "https://api.digitalocean.com",
        docs_url: "https://docs.digitalocean.com/reference/api",
    },
    RecognizedService {
        id: "hetzner",
        display_name: "Hetzner",
        category: ServiceCategory::Infrastructure,
        base_url: "https://api.hetzner.cloud",
        docs_url: "https://docs.hetzner.cloud",
    },
    RecognizedService {
        id: "linode",
        display_name: "Linode (Akamai)",
        category: ServiceCategory::Infrastructure,
        base_url: "https://api.linode.com",
        docs_url: "https://www.linode.com/docs/api",
    },
    RecognizedService {
        id: "netlify",
        display_name: "Netlify",
        category: ServiceCategory::Infrastructure,
        base_url: "https://api.netlify.com",
        docs_url: "https://docs.netlify.com/api/get-started",
    },
    RecognizedService {
        id: "render",
        display_name: "Render",
        category: ServiceCategory::Infrastructure,
        base_url: "https://api.render.com",
        docs_url: "https://render.com/docs/api",
    },
    RecognizedService {
        id: "vercel",
        display_name: "Vercel",
        category: ServiceCategory::Infrastructure,
        base_url: "https://api.vercel.com",
        docs_url: "https://vercel.com/docs/rest-api",
    },
    RecognizedService {
        id: "vultr",
        display_name: "Vultr",
        category: ServiceCategory::Infrastructure,
        base_url: "https://api.vultr.com",
        docs_url: "https://www.vultr.com/api",
    },
    // -- Databases ---------------------------------------------------------------------
    RecognizedService {
        id: "neon",
        display_name: "Neon",
        category: ServiceCategory::Database,
        base_url: "https://api.neon.tech",
        docs_url: "https://neon.tech/docs",
    },
    RecognizedService {
        id: "planetscale",
        display_name: "PlanetScale",
        category: ServiceCategory::Database,
        base_url: "https://api.planetscale.com",
        docs_url: "https://planetscale.com/docs",
    },
    RecognizedService {
        id: "supabase",
        display_name: "Supabase",
        category: ServiceCategory::Database,
        base_url: "",
        docs_url: "https://supabase.com/docs",
    },
    RecognizedService {
        id: "upstash",
        display_name: "Upstash",
        category: ServiceCategory::Database,
        base_url: "",
        docs_url: "https://docs.upstash.com",
    },
    // -- Monitoring --------------------------------------------------------------------
    RecognizedService {
        id: "datadog",
        display_name: "Datadog",
        category: ServiceCategory::Monitoring,
        base_url: "https://api.datadoghq.com",
        docs_url: "https://docs.datadoghq.com/api",
    },
    RecognizedService {
        id: "sentry",
        display_name: "Sentry",
        category: ServiceCategory::Monitoring,
        base_url: "https://sentry.io",
        docs_url: "https://docs.sentry.io/api",
    },
    // -- Commerce ----------------------------------------------------------------------
    RecognizedService {
        id: "shopify",
        display_name: "Shopify",
        category: ServiceCategory::Commerce,
        base_url: "",
        docs_url: "https://shopify.dev/docs/api",
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect;

    #[test]
    fn ids_are_unique() {
        let mut seen = Vec::new();
        for s in recognized() {
            assert!(!seen.contains(&s.id), "duplicate catalogue id {}", s.id);
            seen.push(s.id);
        }
    }

    #[test]
    fn catalogue_and_detector_name_the_same_services() {
        // The two lists must stay in lock-step: a service the detector can guess but the
        // catalogue cannot name would render a detection result with no display metadata.
        let mut catalog_ids: Vec<&str> = recognized().iter().map(|s| s.id).collect();
        catalog_ids.sort_unstable();
        let mut detector_ids: Vec<&str> = detect::known_services()
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        detector_ids.sort_unstable();
        assert_eq!(catalog_ids, detector_ids);
    }

    #[test]
    fn find_matches_recognized() {
        assert_eq!(find("stripe").map(|s| s.display_name), Some("Stripe"));
        assert!(find("totally-unknown-service").is_none());
        for s in recognized() {
            assert!(find(s.id).is_some(), "find cannot see {}", s.id);
        }
    }

    #[test]
    fn every_entry_has_metadata() {
        for s in recognized() {
            assert!(!s.display_name.is_empty(), "{} has no display name", s.id);
            assert!(
                !s.docs_url.starts_with("http://"),
                "{} docs must be https",
                s.id
            );
            assert!(
                s.docs_url.starts_with("https://"),
                "{} has no docs URL",
                s.id
            );
            // A fixed API origin, or an honest empty string for tenant-hosted services.
            assert!(
                s.base_url.is_empty() || s.base_url.starts_with("https://"),
                "{} base_url must be https or empty",
                s.id
            );
        }
    }

    #[test]
    fn category_strings_round_trip() {
        for s in recognized() {
            let text = s.category.as_str();
            let parsed = ServiceCategory::parse(text).expect(text);
            assert_eq!(parsed.as_str(), text);
        }
    }
}
