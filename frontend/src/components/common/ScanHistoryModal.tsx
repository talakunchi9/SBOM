import React, { useMemo, useState } from 'react';
import {
  X,
  History,
  Search,
  CheckCircle2,
  XCircle,
  Clock,
  AlertTriangle,
  Tag,
  ShieldAlert,
  Box,
  Calendar,
  Check,
} from 'lucide-react';
import type { ScanJob } from '../../types';

interface ScanHistoryModalProps {
  isOpen: boolean;
  onClose: () => void;
  applicationName: string;
  moduleName: string;
  scans: ScanJob[];
  currentScanId: string;
  onSelectScan: (scan: ScanJob) => void;
}

export const ScanHistoryModal: React.FC<ScanHistoryModalProps> = ({
  isOpen,
  onClose,
  applicationName,
  moduleName,
  scans,
  currentScanId,
  onSelectScan,
}) => {
  const [query, setQuery] = useState('');

  // Filter scans for this specific application + module (or all for the app if module is 'all')
  const moduleScans = useMemo(() => {
    const appTarget = applicationName.toLowerCase().trim();
    const modTarget = moduleName.toLowerCase().trim();

    return (scans || [])
      .filter((s) => !s.isBulkAggregate)
      .filter((s) => {
        const sApp = (s.applicationName || s.targetProject || '').toLowerCase().trim();
        const sMod = (s.moduleName || s.appService || '').toLowerCase().trim();
        if (appTarget && sApp !== appTarget) return false;
        if (modTarget && modTarget !== 'all' && sMod !== modTarget) return false;
        return true;
      })
      .sort((a, b) => {
        // Sort descending by date
        const timeA = a.completedAt || a.startedAt || a.timestamp || '';
        const timeB = b.completedAt || b.startedAt || b.timestamp || '';
        return timeB.localeCompare(timeA);
      });
  }, [scans, applicationName, moduleName]);

  const filteredScans = useMemo(() => {
    if (!query.trim()) return moduleScans;
    const q = query.toLowerCase().trim();
    return moduleScans.filter((s) => {
      const tag = (s.releaseTag || '').toLowerCase();
      const id = s.id.toLowerCase();
      const date = (s.timestamp || '').toLowerCase();
      const mod = (s.appService || '').toLowerCase();
      return tag.includes(q) || id.includes(q) || date.includes(q) || mod.includes(q);
    });
  }, [moduleScans, query]);

  if (!isOpen) return null;

  const renderStatusBadge = (status: string) => {
    switch (status.toLowerCase()) {
      case 'completed':
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300 border border-emerald-200/80 dark:border-emerald-800/60">
            <CheckCircle2 className="w-3 h-3 text-emerald-500" />
            Completed
          </span>
        );
      case 'failed':
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-rose-50 text-rose-700 dark:bg-rose-950/60 dark:text-rose-300 border border-rose-200/80 dark:border-rose-800/60">
            <XCircle className="w-3 h-3 text-rose-500" />
            Failed
          </span>
        );
      case 'cancelled':
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-gray-100 text-gray-700 dark:bg-gray-800 dark:text-gray-300 border border-gray-200 dark:border-gray-700">
            <AlertTriangle className="w-3 h-3 text-gray-500" />
            Cancelled
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300 border border-blue-200/80 dark:border-blue-800/60">
            <Clock className="w-3 h-3 text-blue-500" />
            {status}
          </span>
        );
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/50 backdrop-blur-xs animate-fadeIn">
      <div
        className="relative w-full max-w-2xl bg-white dark:bg-[#111827] border border-gray-200 dark:border-gray-800 rounded-2xl shadow-2xl overflow-hidden flex flex-col max-h-[85vh]"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between px-5 py-4 border-b border-gray-100 dark:border-gray-800 shrink-0">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-blue-50 dark:bg-blue-950/50 flex items-center justify-center text-blue-600 dark:text-blue-400 border border-blue-200/80 dark:border-blue-800/60">
              <History className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-bold text-gray-900 dark:text-white flex items-center gap-2">
                <span>Scan History</span>
                <span className="text-xs px-2 py-0.5 rounded-md font-mono font-medium bg-gray-100 dark:bg-gray-800 text-gray-600 dark:text-gray-300">
                  {filteredScans.length} {filteredScans.length === 1 ? 'version' : 'versions'}
                </span>
              </h2>
              <p className="text-xs text-gray-500 dark:text-gray-400">
                {applicationName} {moduleName && moduleName !== 'all' ? `· ${moduleName}` : '· All Modules'}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-gray-400 hover:text-gray-600 dark:hover:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors cursor-pointer"
            title="Close"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Search */}
        <div className="p-3 border-b border-gray-100 dark:border-gray-800 bg-gray-50/60 dark:bg-gray-900/40 shrink-0">
          <div className="relative">
            <Search className="w-4 h-4 text-gray-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search scan version (e.g. v1.3), date, or scan ID..."
              className="w-full text-xs pl-9 pr-8 py-2 rounded-xl border border-gray-200 dark:border-gray-700 bg-white dark:bg-gray-800 text-gray-900 dark:text-white placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500 transition-all"
            />
            {query && (
              <button
                type="button"
                onClick={() => setQuery('')}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-gray-400 hover:text-gray-600 dark:hover:text-gray-300 cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>

        {/* Scan List */}
        <div className="flex-1 overflow-y-auto p-4 space-y-2.5">
          {filteredScans.length === 0 ? (
            <div className="py-12 text-center text-xs text-gray-500 dark:text-gray-400 space-y-2">
              <History className="w-8 h-8 text-gray-300 dark:text-gray-600 mx-auto" />
              <p className="font-semibold text-gray-700 dark:text-gray-300">
                {query ? `No scans match "${query}"` : 'No scan history found for this module.'}
              </p>
              <p className="text-[11px] text-gray-400">
                Run a new scan to create version records for this application module.
              </p>
            </div>
          ) : (
            filteredScans.map((scan, index) => {
              const isSelected = currentScanId === scan.id;
              const isCompleted = scan.status.toLowerCase() === 'completed';
              const versionLabel = scan.releaseTag || `v1.0.${moduleScans.length - index}`;

              return (
                <div
                  key={scan.id}
                  onClick={() => {
                    if (isCompleted) {
                      onSelectScan(scan);
                      onClose();
                    }
                  }}
                  className={`p-3.5 rounded-xl border transition-all text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
                    isSelected
                      ? 'border-blue-500 bg-blue-50/40 dark:bg-blue-950/30 ring-2 ring-blue-500/20'
                      : isCompleted
                      ? 'border-gray-200 dark:border-gray-800 bg-white dark:bg-gray-800/80 hover:border-gray-300 dark:hover:border-gray-700 hover:bg-gray-50/50 dark:hover:bg-gray-800 cursor-pointer'
                      : 'border-gray-200 dark:border-gray-800 bg-gray-50/40 dark:bg-gray-900/20 opacity-70 cursor-not-allowed'
                  }`}
                >
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-mono font-bold text-gray-900 dark:text-white text-xs flex items-center gap-1">
                        <Tag className="w-3.5 h-3.5 text-blue-500" />
                        {versionLabel}
                      </span>
                      {renderStatusBadge(scan.status)}
                      {isSelected && (
                        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-bold bg-blue-600 text-white">
                          <Check className="w-2.5 h-2.5" />
                          Currently Viewing
                        </span>
                      )}
                    </div>

                    <div className="flex items-center gap-4 text-[11px] text-gray-500 dark:text-gray-400 flex-wrap">
                      <span className="flex items-center gap-1">
                        <Calendar className="w-3 h-3" />
                        {scan.timestamp || 'Unknown date'}
                      </span>
                      <span className="flex items-center gap-1">
                        <Box className="w-3 h-3" />
                        {scan.componentsFound || 0} components
                      </span>
                      <span className="flex items-center gap-1 text-rose-600 dark:text-rose-400 font-medium">
                        <ShieldAlert className="w-3 h-3" />
                        {scan.cvesFound || 0} vulnerabilities
                      </span>
                    </div>

                    {scan.errorMessage && (
                      <p className="text-[11px] text-rose-500 dark:text-rose-400">
                        Error: {scan.errorMessage}
                      </p>
                    )}
                  </div>

                  <div className="shrink-0 flex items-center gap-2">
                    {isCompleted ? (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectScan(scan);
                          onClose();
                        }}
                        className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                          isSelected
                            ? 'bg-blue-600 text-white shadow-xs'
                            : 'bg-gray-100 dark:bg-gray-700 text-gray-700 dark:text-gray-200 hover:bg-blue-50 dark:hover:bg-blue-950/60 hover:text-blue-600 dark:hover:text-blue-400 border border-gray-200 dark:border-gray-600'
                        }`}
                      >
                        {isSelected ? 'Active' : 'Load Version'}
                      </button>
                    ) : (
                      <span className="text-[11px] text-gray-400 italic">No snapshot</span>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>

        {/* Footer */}
        <div className="px-5 py-3 border-t border-gray-100 dark:border-gray-800 bg-gray-50/70 dark:bg-gray-900/60 flex items-center justify-between text-xs text-gray-500 shrink-0">
          <span>
            Selecting a completed scan loads that version's findings snapshot.
          </span>
          <button
            type="button"
            onClick={onClose}
            className="px-3 py-1.5 bg-white dark:bg-gray-800 border border-gray-200 dark:border-gray-700 rounded-lg text-gray-700 dark:text-gray-300 font-medium hover:bg-gray-50 dark:hover:bg-gray-700 transition-colors cursor-pointer"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
