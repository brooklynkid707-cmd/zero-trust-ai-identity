import { useEffect, useRef } from "react";

interface Props {
  open: boolean;
  context: string;
  action: string;
  mode: "dev" | "entra";
  onConfirm: () => void;
  onCancel: () => void;
}

/**
 * Shown when the API answers 401 insufficient_claims. In Entra mode, confirming
 * opens the Microsoft sign-in popup with the claims challenge, and Conditional
 * Access (policy CA008) demands phishing-resistant MFA before issuing a token
 * that carries acrs=c1. In dev mode the local issuer simulates that token.
 */
export function StepUpDialog({ open, context, action, mode, onConfirm, onCancel }: Props) {
  const ref = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) dialog.showModal();
    if (!open && dialog.open) dialog.close();
  }, [open]);

  return (
    <dialog ref={ref} className="dialog" onCancel={onCancel} aria-labelledby="stepup-title">
      <h2 id="stepup-title">Verify it's you</h2>
      <p>
        <strong>{action}</strong> is a privileged action. Conditional Access requires a fresh, phishing-resistant
        sign-in (authentication context <code>{context}</code>).
      </p>
      <p className="muted small">
        {mode === "entra"
          ? "You'll be asked to use your security key or Windows Hello."
          : "Development mode: the local token issuer will mint a stepped-up token."}
      </p>
      <div className="row end">
        <button className="btn" onClick={onCancel}>
          Cancel
        </button>
        <button className="btn btn-primary" onClick={onConfirm} autoFocus>
          Continue
        </button>
      </div>
    </dialog>
  );
}
