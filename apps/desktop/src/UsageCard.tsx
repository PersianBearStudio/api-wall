import { Fragment, useEffect, useState } from "react";
import { api, type UsagePoint } from "./api";
import type { Lang, StringKey } from "./i18n";

/**
 * The usage/balance block shown under a credential.
 *
 * Honesty rules this card follows, in order:
 *  1. If the credential has never been checked, we say so. Nothing was asked, so nothing is known.
 *  2. If the provider was asked and returned a number, that number is the truth.
 *  3. If the provider was asked and returned no number (or the request failed), we say the number is
 *     unavailable. We never fill the gap with a zero, because a zero reads as "nothing used".
 *  4. A ceiling (`<metric>_limit`) is shown as a separate line, never merged into the usage number.
 */
export default function UsageCard(props: {
  t: (k: StringKey) => string;
  lang: Lang;
  id: string;
  lastValidatedAt: number | null;
}) {
  const { t, id, lastValidatedAt } = props;
  const [points, setPoints] = useState<UsagePoint[] | null>(null);
  const [failed, setFailed] = useState(false);

  // Only the identity of the credential and the time of its last check can change the answer.
  // Re-fetching on every render would fight the vault for no new information.
  useEffect(() => {
    if (lastValidatedAt === null) {
      setPoints(null);
      setFailed(false);
      return;
    }
    let live = true;
    setPoints(null);
    setFailed(false);
    api
      .credentialUsage(id)
      .then((rows) => {
        if (live) setPoints(rows);
      })
      .catch(() => {
        if (live) setFailed(true);
      });
    return () => {
      live = false;
    };
  }, [id, lastValidatedAt]);

  let body: React.ReactNode;

  if (lastValidatedAt === null) {
    body = <p className="note">{t("usage_never_checked")}</p>;
  } else if (failed) {
    body = <p className="note">{t("usage_unavailable")}</p>;
  } else if (points === null) {
    body = <p className="note">{t("loading")}</p>;
  } else {
    // A `_limit` row is a ceiling, not consumption. Everything else is the usage number itself.
    const usageRows = points.filter((p) => !p.metric.endsWith("_limit"));
    const limitRows = points.filter((p) => p.metric.endsWith("_limit"));
    const main = usageRows.find((p) => p.value !== null);
    const shown = main ?? limitRows.find((p) => p.value !== null);

    body = (
      <>
        <dl className="kv">
          <dt>{t("usage_number")}</dt>
          <dd>
            {main && main.value !== null ? (
              <span className="mono">
                {main.value}
                {main.unit ? ` ${main.unit}` : ""}
              </span>
            ) : (
              <span className="note">{t("usage_unavailable")}</span>
            )}
          </dd>
          {limitRows
            .filter((p) => p.value !== null)
            .map((p) => (
              <Fragment key={p.metric}>
                <dt>{t("usage_limit")}</dt>
                <dd className="mono">
                  {p.value}
                  {p.unit ? ` ${p.unit}` : ""}
                </dd>
              </Fragment>
            ))}
        </dl>
        {shown && (
          <p className="note">
            {t("usage_source")}: <span className="mono">{shown.source}</span>
          </p>
        )}
      </>
    );
  }

  return (
    <>
      <div className="section-title">{t("usage_title")}</div>
      {body}
    </>
  );
}
