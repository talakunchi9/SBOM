import React from 'react';
import { createPortal } from 'react-dom';
import { AlertTriangle, X, ShieldAlert, Layers } from 'lucide-react';

export interface DecommissionConfirmModalProps {
  isOpen: boolean;
  onClose: () => void;
  onConfirm: () => void;
  appName: string;
  modules: string[];
  isSubmitting?: boolean;
}

export const DecommissionConfirmModal: React.FC<DecommissionConfirmModalProps> = ({
  isOpen,
  onClose,
  onConfirm,
  appName,
  modules,
  isSubmitting = false,
}) => {
  if (!isOpen) return null;

  return createPortal(
    <div
      className="fixed inset-0 z-[10000] flex items-center justify-center p-4 bg-black/60 backdrop-blur-xs animate-fadeIn"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg bg-white dark:bg-[#111827] border border-gray-200 dark:border-gray-800 rounded-2xl shadow-2xl overflow-hidden animate-scaleUp text-left"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
        aria-labelledby="decommission-dialog-title"
      >
        {/* Header with warning accent */}
        <div className="p-5 border-b border-gray-100 dark:border-gray-800/80 bg-rose-50/50 dark:bg-rose-950/20 flex items-start justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-rose-100 dark:bg-rose-900/60 text-rose-600 dark:text-rose-400 flex items-center justify-center shrink-0">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div>
              <h3
                id="decommission-dialog-title"
                className="text-base font-bold text-gray-900 dark:text-white"
              >
                Decommission Application
              </h3>
              <p className="text-xs text-rose-600 dark:text-rose-400 font-medium">
                Hide application & modules from active views
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close dialog"
            className="p-1 rounded-lg text-gray-400 hover:text-gray-700 dark:hover:text-gray-200 hover:bg-white/80 dark:hover:bg-gray-800 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Content */}
        <div className="p-6 space-y-4">
          <p className="text-xs text-gray-600 dark:text-gray-300 leading-relaxed">
            Are you sure you want to decommission{' '}
            <span className="font-bold text-gray-900 dark:text-white">
              {appName}
            </span>
            ? Decommissioning is per{' '}
            <span className="font-semibold text-rose-600 dark:text-rose-400">
              Application
            </span>
            , which will hide this application and{' '}
            <span className="font-semibold text-gray-900 dark:text-white">
              all of its microservices/modules
            </span>{' '}
            from active totals and views.
          </p>

          {/* Affected modules list */}
          <div className="p-3.5 bg-gray-50 dark:bg-gray-800/60 rounded-xl border border-gray-200/80 dark:border-gray-700/60">
            <div className="flex items-center gap-2 mb-2 text-xs font-bold text-gray-700 dark:text-gray-200">
              <Layers className="w-4 h-4 text-blue-500" />
              <span>Affected Modules ({modules.length}):</span>
            </div>
            <div className="flex flex-wrap gap-1.5 max-h-32 overflow-y-auto pr-1">
              {modules.map((m) => (
                <span
                  key={m}
                  className="px-2.5 py-1 text-xs font-medium rounded-lg bg-white dark:bg-gray-800 border border-gray-200 dark:border-gray-700 text-gray-800 dark:text-gray-200 shadow-2xs"
                >
                  {m}
                </span>
              ))}
            </div>
          </div>

          {/* Impact list */}
          <div className="space-y-1.5 text-xs text-gray-500 dark:text-gray-400 bg-amber-50/60 dark:bg-amber-950/20 p-3.5 rounded-xl border border-amber-200/60 dark:border-amber-800/40">
            <div className="flex items-center gap-1.5 font-bold text-amber-800 dark:text-amber-300 mb-1">
              <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0" />
              <span>What happens next:</span>
            </div>
            <ul className="list-disc list-inside space-y-1 pl-1 text-[11px] text-amber-900/90 dark:text-amber-200/80">
              <li>Excluded from Dashboard KPIs, compliance scores, and risk charts.</li>
              <li>Hidden from Projects, Vulnerabilities, and Software Inventory by default.</li>
              <li>New scans, rescans, and webhooks will be blocked (returning 409).</li>
              <li>Scan history and audit logs remain intact.</li>
              <li>You can restore everything at any time by selecting "Mark Active".</li>
            </ul>
          </div>
        </div>

        {/* Footer actions */}
        <div className="px-6 py-4 bg-gray-50 dark:bg-gray-800/40 border-t border-gray-100 dark:border-gray-800 flex items-center justify-end gap-3">
          <button
            type="button"
            onClick={onClose}
            disabled={isSubmitting}
            className="px-4 py-2 text-xs font-semibold rounded-xl border border-gray-200 dark:border-gray-700 text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            disabled={isSubmitting}
            className="px-4 py-2 text-xs font-bold rounded-xl bg-rose-600 hover:bg-rose-700 active:bg-rose-800 text-white shadow-md shadow-rose-600/20 transition-all cursor-pointer disabled:opacity-50 flex items-center gap-2"
          >
            {isSubmitting ? 'Decommissioning…' : 'Decommission Application'}
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
};
