import { useState } from "react";
import { api, ApiError, setTenant } from "./api";
import { login } from "./auth";
import { ErrorBox, Section } from "./ui";

// Accepting an investor invitation. The token comes from the URL fragment
// (never sent to a server by the browser, never in a Referer). Redemption needs
// the invited, verified email and a fresh MFA sign-in (step-up); the API
// answers every other failure with the same NOT_FOUND.
export function Invite({ token, onRedeemed }: { token: string; onRedeemed: (tenant: string, room: string) => void }) {
  const [nda, setNda] = useState(false);
  const [needNda, setNeedNda] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [stepUp, setStepUp] = useState(false);
  const accept = async () => {
    setBusy(true);
    setError(null);
    try {
      const r = await api.redeem(token, needNda && nda);
      if (r.status === "nda_required") {
        setNeedNda(true);
      } else if (r.tenant_id && r.room_id) {
        setTenant(r.tenant_id);
        onRedeemed(r.tenant_id, r.room_id);
      }
    } catch (e) {
      const err = e instanceof ApiError ? e : new ApiError("INTERNAL", 0);
      if (err.code === "STEP_UP") setStepUp(true);
      else setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <h1>Investor invitation</h1>
      <Section title="Accept the invitation">
        <p>The invitation works only for the email address it was sent to, once, and only after you confirm your sign-in with your authenticator app.</p>
        {stepUp ? (
          <div role="alert" className="error">
            <p>Please confirm it is you: sign in again with your password and your authenticator app.</p>
            <button type="button" onClick={() => void login({ stepUp: true, returnTo: `#/invite/${token}` })}>
              Verify with authenticator
            </button>
          </div>
        ) : (
          <>
            {needNda && (
              <div className="nda">
                <p>This room requires you to accept the company's non-disclosure agreement before you can see it.</p>
                <input id="nda" type="checkbox" checked={nda} onChange={(e) => setNda(e.target.checked)} />
                <label htmlFor="nda">I accept the non-disclosure agreement</label>
              </div>
            )}
            {error && error.code === "NOT_FOUND" ? (
              <div role="alert" className="error">
                <p>This invitation cannot be used. It may have expired, been revoked or used already, or it was sent to a different email address than the one you signed in with.</p>
              </div>
            ) : (
              <ErrorBox error={error} />
            )}
            <button type="button" onClick={() => void accept()} disabled={busy || (needNda && !nda)}>
              {needNda ? "Accept NDA and open room" : "Accept invitation"}
            </button>
          </>
        )}
      </Section>
    </>
  );
}
