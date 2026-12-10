import React, { createContext, useCallback, useContext, useState } from 'react';
import {
  CheckCircle2,
  Info,
  ShieldAlert,
  X,
  XCircle,
} from 'lucide-react';

// =========================================================================
// TOAST NOTIFICATIONS
// =========================================================================
type ToastTone = 'success' | 'error' | 'warning' | 'info';

interface ToastItem {
  id: string;
  tone: ToastTone;
  title: string;
  description?: string;
}

interface ToastContextValue {
  notify: (toast: Omit<ToastItem, 'id'>) => void;
}

const ToastContext = createContext<ToastContextValue>({
  notify: () => {},
});

export function useToast() {
  return useContext(ToastContext);
}

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const dismiss = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const notify = useCallback(
    (toast: Omit<ToastItem, 'id'>) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [...prev.slice(-3), { ...toast, id }]);
      setTimeout(() => dismiss(id), 4500);
    },
    [dismiss]
  );

  return (
    <ToastContext.Provider value={{ notify }}>
      {children}
      <div className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 w-full max-w-sm px-4 sm:px-0 pointer-events-none">
        {toasts.map((t) => {
          const styleTone =
            t.tone === 'success'
              ? 'border-[#BBF7D0] bg-[#FFFFFF]'
              : t.tone === 'error' || t.tone === 'warning'
              ? 'border-[#FECACA] bg-[#FFFFFF]'
              : 'border-[#BFDBFE] bg-[#FFFFFF]';
          const Icon =
            t.tone === 'success'
              ? CheckCircle2
              : t.tone === 'error' || t.tone === 'warning'
              ? XCircle
              : Info;
          const iconBg =
            t.tone === 'success'
              ? 'bg-[#F0FDF4] text-[#16A34A]'
              : t.tone === 'error' || t.tone === 'warning'
              ? 'bg-[#FEF2F2] text-[#DC2626]'
              : 'bg-[#EFF6FF] text-[#2563EB]';
          return (
            <div
              key={t.id}
              role="status"
              className={`pointer-events-auto flex items-start gap-3 rounded-xl border ${styleTone} p-3.5 shadow-md shadow-slate-900/5`}
            >
              <span className={`p-1.5 rounded-lg shrink-0 ${iconBg}`}>
                <Icon className="w-4 h-4" />
              </span>
              <div className="min-w-0 flex-1">
                <p className="text-xs font-semibold text-[#172033]">{t.title}</p>
                {t.description && (
                  <p className="text-[11px] text-[#64748B] mt-0.5 leading-relaxed">{t.description}</p>
                )}
              </div>
              <button
                type="button"
                onClick={() => dismiss(t.id)}
                className="text-[#94A3B8] hover:text-[#172033] transition-colors cursor-pointer"
                aria-label="Dismiss notification"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
}

// =========================================================================
// MODAL & CONFIRMATION DIALOG
// =========================================================================
export function Modal({
  open,
  onClose,
  title,
  subtitle,
  children,
  maxWidth = 'max-w-xl',
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: React.ReactNode;
  maxWidth?: string;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#172033]/35">
      <div
        role="dialog"
        aria-modal="true"
        className={`w-full ${maxWidth} rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xl shadow-slate-900/10 overflow-hidden`}
      >
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-[#E5E7EB] bg-[#F8FAFC]">
          <div>
            <h3 className="text-sm font-semibold text-[#172033]">{title}</h3>
            {subtitle && <p className="text-xs text-[#64748B] mt-0.5">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-[#64748B] hover:text-[#172033] p-1 rounded-md hover:bg-[#F1F5F9] transition-colors cursor-pointer"
            aria-label="Close modal"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-5 max-h-[82vh] overflow-y-auto bg-[#FFFFFF]">{children}</div>
      </div>
    </div>
  );
}

export function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel = 'Confirm',
  tone = 'danger',
  loading = false,
  onCancel,
  onConfirm,
}: {
  open: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  tone?: 'danger' | 'primary';
  loading?: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  return (
    <Modal open={open} onClose={onCancel} title={title} maxWidth="max-w-md">
      <div className="space-y-4">
        <p className="text-xs text-[#64748B] leading-relaxed">{message}</p>
        <div className="flex justify-end gap-2.5 pt-2">
          <button
            type="button"
            onClick={onCancel}
            disabled={loading}
            className="px-4 py-2 rounded-lg text-xs font-medium bg-[#FFFFFF] text-[#172033] border border-[#E2E8F0] hover:bg-[#F1F5F9] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            disabled={loading}
            className={`px-4 py-2 rounded-lg text-xs font-semibold text-[#FFFFFF] transition-colors disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer ${
              tone === 'danger'
                ? 'bg-[#DC2626] hover:bg-[#B91C1C]'
                : 'bg-[#2563EB] hover:bg-[#1D4ED8]'
            }`}
          >
            {loading ? 'Processing...' : confirmLabel}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// =========================================================================
// LOADING SKELETON, EMPTY STATE, ERROR BANNER & BOUNDARY
// =========================================================================
export function LoadingSkeleton({ rows = 4 }: { rows?: number }) {
  return (
    <div className="space-y-4 animate-pulse">
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {[1, 2, 3, 4].map((i) => (
          <div key={i} className="h-28 rounded-xl bg-[#FFFFFF] border border-[#E2E8F0]" />
        ))}
      </div>
      <div className="rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] p-5 space-y-3">
        {Array.from({ length: rows }).map((_, idx) => (
          <div key={idx} className="h-10 rounded-lg bg-[#F1F5F9]" />
        ))}
      </div>
    </div>
  );
}

export function EmptyState({
  icon: Icon = ShieldAlert,
  title,
  description,
  action,
}: {
  icon?: React.ComponentType<{ className?: string }>;
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center text-center py-12 px-6 rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-xs">
      <div className="w-11 h-11 rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] flex items-center justify-center mb-3.5">
        <Icon className="w-5 h-5 text-[#2563EB]" />
      </div>
      <h3 className="text-sm font-semibold text-[#172033]">{title}</h3>
      <p className="text-xs text-[#64748B] max-w-md mt-1.5 leading-relaxed">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorBanner({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="flex items-center justify-between gap-4 rounded-xl bg-[#FEF2F2] border border-[#FECACA] px-4 py-3">
      <div className="flex items-center gap-2.5 text-xs font-medium text-[#991B1B]">
        <XCircle className="w-4 h-4 text-[#DC2626] shrink-0" />
        <span>{message}</span>
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="px-3 py-1 rounded-md text-xs font-medium bg-[#FFFFFF] text-[#991B1B] border border-[#FECACA] hover:bg-[#FEE2E2] whitespace-nowrap shrink-0 cursor-pointer"
        >
          Retry
        </button>
      )}
    </div>
  );
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
}

export class ErrorBoundary extends React.Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, errorMessage: '' };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, errorMessage: error.message || 'Unexpected workspace error' };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-[#F8FAFC] text-[#172033] flex items-center justify-center p-6">
          <div className="max-w-md w-full rounded-xl bg-[#FFFFFF] border border-[#E2E8F0] shadow-sm p-6 space-y-4">
            <div className="flex items-center gap-2.5 text-[#DC2626]">
              <XCircle className="w-5 h-5" />
              <h2 className="text-sm font-semibold text-[#172033]">Workspace Render Error</h2>
            </div>
            <p className="text-xs text-[#64748B] leading-relaxed">{this.state.errorMessage}</p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="px-4 py-2 rounded-lg text-xs font-semibold bg-[#2563EB] text-[#FFFFFF] hover:bg-[#1D4ED8] cursor-pointer"
            >
              Reload SentinelLab
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
