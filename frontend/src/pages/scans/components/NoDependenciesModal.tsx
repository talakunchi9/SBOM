import React, { useEffect } from 'react';
import { createPortal } from 'react-dom';
import { AlertTriangle, FileCode, X } from 'lucide-react';
import type { ScanJob } from '../../../types';

export interface NoDependenciesModalProps {
  scan: ScanJob | null;
  onClose: () => void;
  onViewLogs: (scan: ScanJob) => void;
}

const SUPPORTED_MANIFEST_EXAMPLES = [
  'package.json / package-lock.json / yarn.lock / pnpm-lock.yaml',
  'requirements.txt / pyproject.toml / Pipfile.lock / poetry.lock',
  'pom.xml / build.gradle / gradle.lockfile',
  'go.mod / go.sum / Cargo.toml / Cargo.lock',
  '*.csproj / packages.config / packages.lock.json',
  'CycloneDX (.json/.xml) / SPDX (.json/.spdx)',
];

export const NoDependenciesModal: React.FC<NoDependenciesModalProps> = ({
  scan,
  onClose,
  onViewLogs,
}) => {
  useEffect(() => {
    if (!scan) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [scan, onClose]);

  if (!scan) return null;

  const noManifestEvent = scan.events?.find((e) =>
    (e.message || '').toLowerCase().includes('no supported dependency manifests'),
  );

  return createPortal(
    <div
      className="fixed inset-0 z-50 bg-gray-900/60 backdrop-blur-xs flex items-center justify-center p-4"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      role="dialog"
      aria-modal="true"
      aria-labelledby="no-deps-modal-title"
    >
      <div className="bg-white dark:bg-gray-900 border border-gray-200 dark:border-gray-800 rounded-2xl max-w-md w-full shadow-2xl overflow-hidden animate-in fade-in zoom-in-95 duration-150">
        <div className="px-6 py-4 border-b border-gray-100 dark:border-gray-800 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-10 h-10 rounded-xl bg-amber-50 dark:bg-amber-950/60 text-amber-600 dark:text-amber-400 flex items-center justify-center shrink-0">
              <AlertTriangle className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <h3
                id="no-deps-modal-title"
                className="text-sm font-bold text-gray-900 dark:text-white truncate"
              >
                No Dependencies Found
              </h3>
              <p className="text-xs text-gray-500 dark:text-gray-400 truncate mt-0.5">
                {scan.targetProject}
                {scan.appService ? ` / ${scan.appService}` : ''}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-gray-400 hover:text-gray-600 dark:hover:text-gray-200 hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors cursor-pointer"
            aria-label="Close popup"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 space-y-4 text-xs">
          <div className="p-3.5 rounded-xl bg-amber-50/80 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/70 text-amber-900 dark:text-amber-200 leading-relaxed">
            {noManifestEvent ? (
              <p>
                The scanned source contained <strong>no supported dependency manifests or lockfiles</strong>, so 0 SBOM components were extracted.
              </p>
            ) : (
              <p>
                The scan completed with <strong>0 dependencies</strong>. Either no dependency manifests were present or the manifests declared no external packages.
              </p>
            )}
          </div>

          <div className="space-y-2">
            <p className="font-semibold text-gray-800 dark:text-gray-200 flex items-center gap-1.5">
              <FileCode className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
              Supported dependency files & SBOM formats:
            </p>
            <ul className="space-y-1 text-[11px] text-gray-600 dark:text-gray-400 bg-gray-50 dark:bg-gray-800/50 border border-gray-200/80 dark:border-gray-800 rounded-xl p-3 font-mono">
              {SUPPORTED_MANIFEST_EXAMPLES.map((item) => (
                <li key={item} className="truncate">
                  • {item}
                </li>
              ))}
            </ul>
          </div>
        </div>

        <div className="px-6 py-3.5 bg-gray-50/70 dark:bg-gray-800/30 border-t border-gray-100 dark:border-gray-800 flex items-center justify-end gap-2.5">
          <button
            type="button"
            onClick={() => onViewLogs(scan)}
            className="px-4 py-1.5 rounded-lg border border-gray-300 dark:border-gray-700 text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-800 text-xs font-medium cursor-pointer transition-colors"
          >
            View Scan Details
          </button>
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold cursor-pointer shadow-sm shadow-blue-500/20 transition-colors"
          >
            OK
          </button>
        </div>
      </div>
    </div>,
    document.body,
  );
};
