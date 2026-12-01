import React, { useEffect, useState } from 'react';
import { Download, RefreshCw, RotateCcw, Search, ShieldAlert, ClipboardList } from 'lucide-react';
import { ApiAuditLogItem, downloadAuditLogsCsv, listAuditLogs } from '../../../api/audit';
import { TablePagination } from '../../../components/common/TablePagination';
import { useAppState } from '../../../context/AppStateContext';

const EVENT_TYPES = [
  'All',
  'APP_CREATED',
  'MODULE_CREATED',
  'APP_DECOMMISSIONED',
  'APP_REACTIVATED',
  'SCAN_LAUNCHED',
  'SCAN_COMPLETED',
  'SCAN_FAILED',
  'SCAN_CANCELLED',
  'SCAN_RESCANNED',
  'VULN_DETECTED',
  'VULN_STATUS_CHANGED',
  'VULN_AUTO_CLOSED',
  'VEX_STATUS_UPDATED',
  'INVENTORY_ADDED',
  'INVENTORY_DELETED',
  'CREDENTIAL_SAVED',
  'CREDENTIAL_REVOKED',
  'SBOM_EXPORTED',
];

export const AuditLogsTab: React.FC = () => {
  const { projects, addToast } = useAppState();
  const [items, setItems] = useState<ApiAuditLogItem[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(15);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);

  const [search, setSearch] = useState('');
  const [eventType, setEventType] = useState('All');
  const [application, setApplication] = useState('All');
  const [moduleName, setModuleName] = useState('');
  const [actor, setActor] = useState('All');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');

  const fetchLogs = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await listAuditLogs({
        event_type: eventType,
        application,
        module: moduleName.trim() || undefined,
        actor,
        date_from: dateFrom || undefined,
        date_to: dateTo || undefined,
        q: search.trim() || undefined,
        page,
        limit: pageSize,
      });
      setItems(res.items || []);
      setTotal(res.total || 0);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load audit logs from backend.');
      setItems([]);
      setTotal(0);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void fetchLogs();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [eventType, application, moduleName, actor, dateFrom, dateTo, search, page, pageSize]);

  const handleReset = () => {
    setSearch('');
    setEventType('All');
    setApplication('All');
    setModuleName('');
    setActor('All');
    setDateFrom('');
    setDateTo('');
    setPage(1);
  };

  const handleExportCsv = async () => {
    setExporting(true);
    try {
      await downloadAuditLogsCsv({
        event_type: eventType,
        application,
        module: moduleName.trim() || undefined,
        actor,
        date_from: dateFrom || undefined,
        date_to: dateTo || undefined,
        q: search.trim() || undefined,
      });
      addToast({ type: 'success', title: 'Audit Logs Exported', message: 'Downloaded sbom_audit_logs.csv.' });
    } catch (err) {
      addToast({
        type: 'error',
        title: 'Export Failed',
        message: err instanceof Error ? err.message : 'Could not export audit logs CSV.',
      });
    } finally {
      setExporting(false);
    }
  };

  const formatTimestamp = (ts: string) => {
    if (!ts) return '—';
    const d = new Date(ts);
    if (Number.isNaN(d.getTime())) return ts;
    return d.toLocaleString('en-US', {
      month: 'short',
      day: '2-digit',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  };

  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);

  return (
    <div className="space-y-4">
      {/* Filter & Action Toolbar */}
      <div className="bg-white dark:bg-[#111827] border border-gray-200 dark:border-gray-800 rounded-xl p-4 shadow-2xs space-y-3">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="relative flex-1 max-w-md">
            <Search className="w-4 h-4 text-gray-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={search}
              onChange={(e) => { setSearch(e.target.value); setPage(1); }}
              placeholder="Search CVE ID, entity ID, summary, or reason..."
              className="w-full pl-9 pr-3 py-2 text-xs bg-gray-50 dark:bg-gray-800 border border-gray-200 dark:border-gray-700 rounded-lg text-gray-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-blue-500/20"
            />
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <button
              type="button"
              onClick={() => void fetchLogs()}
              className="px-3 py-2 text-xs font-semibold rounded-lg border border-gray-200 dark:border-gray-700 bg-white dark:bg-gray-800 text-gray-700 dark:text-gray-300 hover:bg-gray-50 dark:hover:bg-gray-700 inline-flex items-center gap-1.5 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              onClick={handleExportCsv}
              disabled={exporting}
              className="px-3 py-2 text-xs font-semibold rounded-lg bg-blue-600 hover:bg-blue-700 text-white inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{exporting ? 'Exporting…' : 'Export CSV'}</span>
            </button>
          </div>
        </div>

        <div className="flex items-center gap-2.5 flex-wrap text-xs pt-2 border-t border-gray-100 dark:border-gray-800">
          <select
            value={eventType}
            onChange={(e) => { setEventType(e.target.value); setPage(1); }}
            className="px-2.5 py-1.5 rounded-lg border border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-800 text-gray-800 dark:text-gray-200"
          >
            {EVENT_TYPES.map((et) => (
              <option key={et} value={et}>{et === 'All' ? 'All Events' : et}</option>
            ))}
          </select>

          <select
            value={application}
            onChange={(e) => { setApplication(e.target.value); setPage(1); }}
            className="px-2.5 py-1.5 rounded-lg border border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-800 text-gray-800 dark:text-gray-200"
          >
            <option value="All">All Applications</option>
            {projects.map((p) => (
              <option key={p.id} value={p.name}>{p.name}</option>
            ))}
          </select>

          <input
            type="text"
            value={moduleName}
            onChange={(e) => { setModuleName(e.target.value); setPage(1); }}
            placeholder="Module..."
            className="px-2.5 py-1.5 rounded-lg border border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-800 text-gray-800 dark:text-gray-200 w-32"
          />

          <select
            value={actor}
            onChange={(e) => { setActor(e.target.value); setPage(1); }}
            className="px-2.5 py-1.5 rounded-lg border border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-800 text-gray-800 dark:text-gray-200"
          >
            <option value="All">All Actors</option>
            <option value="admin">admin</option>
            <option value="SYSTEM">SYSTEM</option>
          </select>

          <input
            type="date"
            value={dateFrom}
            onChange={(e) => { setDateFrom(e.target.value); setPage(1); }}
            aria-label="From date"
            className="px-2.5 py-1.5 rounded-lg border border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-800 text-gray-800 dark:text-gray-200"
          />
          <input
            type="date"
            value={dateTo}
            onChange={(e) => { setDateTo(e.target.value); setPage(1); }}
            aria-label="To date"
            className="px-2.5 py-1.5 rounded-lg border border-gray-200 dark:border-gray-700 bg-gray-50 dark:bg-gray-800 text-gray-800 dark:text-gray-200"
          />

          <button
            type="button"
            onClick={handleReset}
            className="text-gray-500 hover:text-red-600 dark:hover:text-red-400 inline-flex items-center gap-1 ml-auto cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset</span>
          </button>
        </div>
      </div>

      {/* Audit Logs Table */}
      <div className="bg-white dark:bg-[#111827] border border-gray-200 dark:border-gray-800 rounded-xl shadow-2xs overflow-hidden">
        {error ? (
          <div className="p-8 text-center space-y-2">
            <ShieldAlert className="w-6 h-6 text-rose-500 mx-auto" />
            <p className="text-xs font-semibold text-rose-600 dark:text-rose-400">{error}</p>
          </div>
        ) : loading ? (
          <div className="p-10 text-center text-xs text-gray-500 dark:text-gray-400">
            Loading audit logs from PostgreSQL…
          </div>
        ) : items.length === 0 ? (
          <div className="p-10 text-center space-y-2">
            <ClipboardList className="w-7 h-7 text-gray-400 mx-auto" />
            <p className="text-xs font-semibold text-gray-700 dark:text-gray-300">No audit log records found.</p>
            <p className="text-[11px] text-gray-500">Adjust filters or perform an action to record audit events.</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs min-w-[1100px]">
              <thead>
                <tr className="bg-gray-50 dark:bg-gray-800/60 border-b border-gray-200 dark:border-gray-800 text-[11px] uppercase tracking-wider text-gray-500 dark:text-gray-400">
                  <th className="py-3 px-3 font-semibold whitespace-nowrap">Date & Time</th>
                  <th className="py-3 px-3 font-semibold whitespace-nowrap">Event</th>
                  <th className="py-3 px-3 font-semibold whitespace-nowrap">Entity</th>
                  <th className="py-3 px-3 font-semibold whitespace-nowrap">Application</th>
                  <th className="py-3 px-3 font-semibold whitespace-nowrap">Module</th>
                  <th className="py-3 px-3 font-semibold whitespace-nowrap">Actor</th>
                  <th className="py-3 px-3 font-semibold">Summary</th>
                  <th className="py-3 px-3 font-semibold">Reason</th>
                  <th className="py-3 px-3 font-semibold whitespace-nowrap">Source</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-100 dark:divide-gray-800">
                {items.map((row) => (
                  <tr key={row.id} className="hover:bg-gray-50/70 dark:hover:bg-gray-800/40">
                    <td className="py-2.5 px-3 font-mono text-[11px] text-gray-500 whitespace-nowrap">
                      {formatTimestamp(row.created_at)}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold font-mono bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700">
                        {row.event_type}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap font-mono text-[11px] text-gray-700 dark:text-gray-300">
                      {row.entity_type ? `${row.entity_type}: ${row.entity_id || '—'}` : row.entity_id || '—'}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap font-semibold text-gray-900 dark:text-white">
                      {row.application_name || '—'}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap font-mono text-gray-600 dark:text-gray-400">
                      {row.module_name || '—'}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                        row.actor === 'SYSTEM'
                          ? 'bg-purple-50 dark:bg-purple-950/60 text-purple-700 dark:text-purple-300'
                          : 'bg-blue-50 dark:bg-blue-950/60 text-blue-700 dark:text-blue-300'
                      }`}>
                        {row.actor}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-gray-800 dark:text-gray-200 max-w-xs">
                      {row.summary}
                    </td>
                    <td className="py-2.5 px-3 text-gray-600 dark:text-gray-400 max-w-xs">
                      {row.reason || '—'}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap text-gray-500">
                      {row.source || 'System'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {total > 0 && (
          <div className="px-4 py-3 border-t border-gray-100 dark:border-gray-800">
            <TablePagination
              currentPage={safePage}
              totalItems={total}
              pageSize={pageSize}
              onPageChange={setPage}
              onPageSizeChange={(sz) => { setPageSize(sz); setPage(1); }}
              itemLabel="events"
            />
          </div>
        )}
      </div>
    </div>
  );
};
