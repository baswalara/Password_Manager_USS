import { GlobeIcon } from '../components/icons';
import { Modal } from '../components/ui';
import type { BridgeApprovalRequest } from '../lib/types';

/**
 * Approval prompt for the browser extension. "Deny" is the default focused
 * action and closing the dialog denies, so an accidental Enter or Esc never
 * grants access. The full origin is shown so the user can spot look-alike
 * domains.
 */
export function BridgeApprovalDialog({ request, onAnswer }: { request: BridgeApprovalRequest; onAnswer: (allow: boolean) => void }) {
  let host = request.origin;
  try {
    host = new URL(request.origin).host;
  } catch {
    // keep the raw origin
  }
  return (
    <Modal
      title="Browser extension request"
      onClose={() => onAnswer(false)}
      footer={
        <>
          <button type="button" className="btn-secondary" onClick={() => onAnswer(false)} data-autofocus>
            Deny
          </button>
          <button type="button" className="btn-primary" onClick={() => onAnswer(true)}>
            Allow until the vault locks
          </button>
        </>
      }
    >
      <div className="flex items-start gap-4">
        <div className="rounded-xl bg-accent-600/20 p-3 text-accent-300">
          <GlobeIcon className="h-6 w-6" />
        </div>
        <div className="min-w-0 text-sm text-neutral-300">
          <p>The Aegis Vault browser extension wants to {request.action}</p>
          <p className="mt-3 break-all rounded-lg bg-neutral-950 px-3 py-2 font-mono text-base text-white">{request.origin}</p>
          {request.credentialTitle ? (
            <p className="mt-3">
              Login: <strong className="text-white">{request.credentialTitle}</strong>
            </p>
          ) : null}
          <p className="mt-3 text-xs text-neutral-400">
            Only allow this if you are on <strong className="text-neutral-200">{host}</strong> right now and you opened the extension yourself. Look-alike addresses (for example extra words or letters) are a sign of phishing.
          </p>
          <p className="mt-3 text-xs text-neutral-400">
            Your browser may close the extension popup while you answer here. After allowing, click the Aegis Vault button in the browser again – it will then show your logins straight away.
          </p>
        </div>
      </div>
    </Modal>
  );
}
