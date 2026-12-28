import React, { useState, useMemo, useEffect, useRef } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Search,
  Filter,
  Download,
  ChevronDown,
  FileJson,
  MoreVertical,
  Layers,
  Folder,
  CheckCircle2,
  AlertTriangle,
  RotateCcw,
  ArrowRight,
  Shield,
  Box,
  Package,
  X,
  GitBranch,
  FileCode,
  Eye,
} from 'lucide-react';
import { useAppState } from '../../context/AppStateContext';
import { Vulnerability, Severity, VexStatus } from '../../types';
import {
  extractVulnName,
  getPackageOccurrences,
  listApplications,
  listScopedVulnerabilities,
  PackageOccurrenceUsage,
  PackageOccurrencesResponse,
} from '../../api/client';
import { TablePagination } from '../../components/common/TablePagination';
import { ScopeSelector, ScopeValue } from '../../components/common/ScopeSelector';

export const Vulnerabilities: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const { vulnerabilities, projects, components, scansHistory, addToast, updateVulnerabilityStatus, showDecommissioned, setShowDecommissioned, triageRecords } = useAppState();

  // Project, Scan, and App Filter states - initialize from URL query params
  const [applicationFilter, setApplicationFilter] = useState<string>(searchParams.get('project') || 'all');
  const [scanFilter, setScanFilter] = useState<string>(searchParams.get('scan') || 'all');
  const [appFilter, setAppFilter] = useState<string>(searchParams.get('app') || 'all');
  const [searchQuery, setSearchQuery] = useState<string>(searchParams.get('search') || '');

  // Severity Filter state
  const [selectedSeverity, setSelectedSeverity] = useState<string>(searchParams.get('severity') || 'All');

  // Status & VEX filters (toggleable via Filters button)
  const urlStatus = searchParams.get('status') || 'All';
  const [showFiltersPanel, setShowFiltersPanel] = useState<boolean>(urlStatus !== 'All');
  const [statusFilter, setStatusFilter] = useState<string>(urlStatus);
  const [vexFilter, setVexFilter] = useState<string>('All');
  const [scanScopedVulns, setScanScopedVulns] = useState<Vulnerability[] | null>(null);
  const [loadingScanScope, setLoadingScanScope] = useState<boolean>(false);
  const [currentPage, setCurrentPage] = useState<number>(1);
  const [pageSize, setPageSize] = useState<number>(15);
  const [sortBy, setSortBy] = useState<string>('severity');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [exportMenuOpen, setExportMenuOpen] = useState<boolean>(false);
  const exportMenuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!exportMenuOpen) return;
    const handleOutside = (e: MouseEvent) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(e.target as Node)) {
        setExportMenuOpen(false);
      }
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setExportMenuOpen(false);
    };
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleEsc);
    };
  }, [exportMenuOpen]);
  const [debouncedSearchQuery, setDebouncedSearchQuery] = useState<string>(searchQuery);
  const [serverPageData, setServerPageData] = useState<{
    items: Vulnerability[];
    total: number;
    summary: { total: number; critical: number; high: number; medium: number; low: number };
  } | null>(null);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearchQuery(searchQuery), 200);
    return () => clearTimeout(timer);
  }, [searchQuery]);

  useEffect(() => {
    const nextStatus = searchParams.get('status') || 'All';
    setStatusFilter(nextStatus);
    if (nextStatus !== 'All') setShowFiltersPanel(true);
  }, [searchParams]);

  // Fetch server-filtered and paginated vulnerabilities from backend
  useEffect(() => {
    const controller = new AbortController();
    let active = true;
    const timer = setTimeout(() => {
      if (!active) return;
      setLoadingScanScope(true);
      listScopedVulnerabilities({
        scope: 'latest',
        scanId: scanFilter && scanFilter !== 'all' ? scanFilter : undefined,
        application: applicationFilter !== 'all' ? applicationFilter : undefined,
        module: appFilter !== 'all' ? appFilter : undefined,
        severity: selectedSeverity !== 'All' ? selectedSeverity : undefined,
        status: statusFilter !== 'All' ? statusFilter : undefined,
        vexStatus: vexFilter !== 'All' ? vexFilter : undefined,
        q: debouncedSearchQuery.trim() || undefined,
        sortBy,
        sortDir,
        include_decommissioned: showDecommissioned,
        include_fixed: statusFilter === 'All' || statusFilter === 'Fixed',
        limit: pageSize,
        offset: (currentPage - 1) * pageSize,
        signal: controller.signal,
      })
        .then((res) => {
          if (active && !controller.signal.aborted) {
            setServerPageData({
              items: res.items,
              total: res.total,
              summary: res.summary,
            });
            if (scanFilter && scanFilter !== 'all') {
              setScanScopedVulns(res.items);
            } else {
              setScanScopedVulns(null);
            }
          }
        })
        .catch(() => {
          if (active && !controller.signal.aborted) {
            setServerPageData(null);
            if (scanFilter && scanFilter !== 'all') {
              setScanScopedVulns(null);
            }
          }
        })
        .finally(() => {
          if (active && !controller.signal.aborted) {
            setLoadingScanScope(false);
          }
        });
    }, 30);
    return () => {
      active = false;
      clearTimeout(timer);
      controller.abort();
    };
  }, [
    scanFilter,
    applicationFilter,
    appFilter,
    selectedSeverity,
    statusFilter,
    vexFilter,
    debouncedSearchQuery,
    sortBy,
    sortDir,
    showDecommissioned,
    currentPage,
    pageSize,
  ]);

  // SC-03: Package occurrence tracking & drawer state
  const [occurrenceStats, setOccurrenceStats] = useState<
    Record<string, { count: number; appsCount: number; modulesCount: number }>
  >({});
  const [selectedPackageForDrawer, setSelectedPackageForDrawer] = useState<string | null>(null);
  const [drawerData, setDrawerData] = useState<PackageOccurrencesResponse | null>(null);
  const [loadingDrawer, setLoadingDrawer] = useState(false);
  const [drawerFilter, setDrawerFilter] = useState('');

  // Business & Technical Owner resolution maps from application catalog
  const [appBusinessOwners, setAppBusinessOwners] = useState<Record<string, string>>({});
  const [appTechnicalOwners, setAppTechnicalOwners] = useState<Record<string, string>>({});

  useEffect(() => {
    let active = true;
    listApplications()
      .then((data) => {
        if (!active) return;
        const bizMap: Record<string, string> = {};
        const techMap: Record<string, string> = {};
        (data.applications || data.projects || []).forEach((p) => {
          const key = p.name.toLowerCase().trim();
          const biz = (p as any).business_owner || p.ownership;
          if (biz && biz !== '—') {
            bizMap[key] = biz;
          }
          const tech = (p as any).technical_owner;
          if (tech && tech !== '—') {
            techMap[key] = tech;
          }
        });
        setAppBusinessOwners(bizMap);
        setAppTechnicalOwners(techMap);
      })
      .catch(() => { });
    return () => {
      active = false;
    };
  }, []);

  const resolveBizOwner = (v: Vulnerability): string => {
    const projKey = (v.project || '').toLowerCase().trim();
    const appKey = (v.application || '').toLowerCase().trim();
    return (
      v.businessOwner ||
      (v as any).business_owner ||
      appBusinessOwners[projKey] ||
      appBusinessOwners[appKey] ||
      (scansHistory || []).find((s) => s.targetProject?.toLowerCase() === projKey)?.businessOwner ||
      (scansHistory || []).find((s) => s.appService?.toLowerCase() === appKey)?.businessOwner ||
      '—'
    );
  };

  const resolveTechOwner = (v: Vulnerability): string => {
    const projKey = (v.project || '').toLowerCase().trim();
    const appKey = (v.application || '').toLowerCase().trim();
    return (
      (v as any).technicalOwner ||
      (v as any).technical_owner ||
      appTechnicalOwners[projKey] ||
      appTechnicalOwners[appKey] ||
      ((projects || []).find((p) => p.name.toLowerCase().trim() === projKey) as any)?.technicalOwner ||
      ((scansHistory || []).find((s) => s.targetProject?.toLowerCase() === projKey) as any)?.technicalOwner ||
      ((scansHistory || []).find((s) => s.appService?.toLowerCase() === appKey) as any)?.technicalOwner ||
      v.owner ||
      '—'
    );
  };

  // Sync state if URL query param changes
  useEffect(() => {
    const urlProj = searchParams.get('project') || 'all';
    const urlScan = searchParams.get('scan') || 'all';
    const urlApp = searchParams.get('app') || 'all';
    if (urlProj !== applicationFilter) setApplicationFilter(urlProj);
    if (urlScan !== scanFilter) setScanFilter(urlScan);
    if (urlApp !== appFilter) setAppFilter(urlApp);

    const urlSev = searchParams.get('severity') || 'All';
    if (urlSev !== selectedSeverity) setSelectedSeverity(urlSev);

    const urlSearch = searchParams.get('search') || '';
    if (urlSearch !== searchQuery) setSearchQuery(urlSearch);
  }, [searchParams]);

  const activeScanName = useMemo(() => {
    if (scanFilter && scanFilter !== 'all') {
      const targetScan = (scansHistory || []).find((s) => s.id === scanFilter);
      if (targetScan) {
        return `${targetScan.targetProject} / ${targetScan.appService || 'Main'} / ${targetScan.releaseTag || 'v1.0.0'}`;
      }
      return scanFilter.slice(0, 8);
    }
    if (appFilter && appFilter !== 'all') {
      return applicationFilter !== 'all' ? `${applicationFilter} / ${appFilter}` : appFilter;
    }
    return applicationFilter && applicationFilter !== 'all' ? applicationFilter : '';
  }, [appFilter, scanFilter, scansHistory, applicationFilter]);

  // Handle unified scope and scan dropdown change
  const handleScopeChange = (nextScope: ScopeValue | string) => {
    const newParams = new URLSearchParams(searchParams);
    if (typeof nextScope === 'string') {
      if (nextScope === 'all') {
        newParams.delete('project');
        newParams.delete('scan');
        newParams.delete('app');
        setApplicationFilter('all');
        setScanFilter('all');
        setAppFilter('all');
      }
      setSearchParams(newParams);
      return;
    }

    const { project, app, scan } = nextScope;
    if (project === 'all') {
      newParams.delete('project');
      newParams.delete('scan');
      newParams.delete('app');
      setApplicationFilter('all');
      setScanFilter('all');
      setAppFilter('all');
    } else {
      newParams.set('project', project);
      setApplicationFilter(project);

      if (app === 'all') {
        newParams.delete('app');
        setAppFilter('all');
      } else {
        newParams.set('app', app);
        setAppFilter(app);
      }

      if (scan === 'all') {
        newParams.delete('scan');
        setScanFilter('all');
      } else {
        newParams.set('scan', scan);
        setScanFilter(scan);
      }
    }
    setSearchParams(newParams);
  };

  // Decommissioned application identifiers set
  const decommAppNames = useMemo(() => {
    const set = new Set<string>();
    (projects || []).forEach((p) => {
      const status = (p.lifecycleStatus || (p as any).lifecycle_status || '').toLowerCase().trim();
      if (status === 'decommissioned' || status === 'inactive') {
        if (p.name) set.add(p.name.toLowerCase().trim());
        if (p.id) set.add(p.id.toLowerCase().trim());
      }
    });
    (scansHistory || []).forEach((s) => {
      if (s.isBulkAggregate) return;
      const status = (s.lifecycleStatus || (s as any).lifecycle_status || '').toLowerCase().trim();
      if (status === 'decommissioned' || status === 'inactive') {
        if (s.targetProject) set.add(s.targetProject.toLowerCase().trim());
      }
    });
    return set;
  }, [projects, scansHistory]);

  // Scoped vulnerabilities based on selected single scan, microservice, or project
  const projectScopedVulns = useMemo(() => {
    let baseList = vulnerabilities || [];
    if (!showDecommissioned) {
      baseList = baseList.filter((v) => {
        const pKey = (v.project || '').toLowerCase().trim();
        const aKey = (v.application || '').toLowerCase().trim();
        return !decommAppNames.has(pKey) && !decommAppNames.has(aKey);
      });
    }

    // 1. Direct scan ID match (fetched from backend for older/specific scan versions)
    if (scanFilter && scanFilter !== 'all') {
      if (scanScopedVulns !== null) return scanScopedVulns;
      const byScan = baseList.filter((v) => v.scanId === scanFilter);
      if (byScan.length > 0) return byScan;
    }

    // 2. Single scan / microservice match (by application name and parent project)
    if (appFilter && appFilter !== 'all') {
      const targetApp = appFilter.toLowerCase().trim();
      const targetProj = applicationFilter && applicationFilter !== 'all' ? applicationFilter.toLowerCase().trim() : '';
      const byApp = baseList.filter((v) => {
        const a = (v.application || '').toLowerCase().trim();
        const p = (v.project || '').toLowerCase().trim();
        const appMatches = a === targetApp || (v.scanId && v.scanId.toLowerCase().includes(targetApp));
        const projMatches = !targetProj || p === targetProj;
        return appMatches && projMatches;
      });
      if (byApp.length > 0) return byApp;
    }

    // 3. Project-level match (aggregates all microservices for that project)
    if (applicationFilter && applicationFilter !== 'all') {
      const target = applicationFilter.toLowerCase().trim();
      const exact = baseList.filter((v) => {
        const p = (v.project || '').toLowerCase().trim();
        return p === target;
      });
      if (exact.length > 0) return exact;

      // Fallback matching
      return baseList.filter((v) => {
        const p = (v.project || '').toLowerCase().trim();
        const a = (v.application || '').toLowerCase().trim();
        return p === target || a === target || (target.length > 2 && (p.includes(target) || a.includes(target)));
      });
    }

    return baseList;
  }, [vulnerabilities, scanScopedVulns, applicationFilter, scanFilter, appFilter, showDecommissioned, decommAppNames]);

  // Auto-closed / resolved triage records that no longer appear in latest-scan findings
  const autoClosedFromTriage = useMemo<Vulnerability[]>(() => {
    if (scanFilter && scanFilter !== 'all') return [];
    const existingKeys = new Set(
      projectScopedVulns.map(
        (v) => `${(v.cve || '').toUpperCase()}|${(v.project || '').toLowerCase().trim()}|${(v.application || '').toLowerCase().trim()}`,
      ),
    );
    const out: Vulnerability[] = [];
    for (const t of triageRecords || []) {
      const st = (t.status || '').toLowerCase();
      if (st !== 'resolved' && st !== 'closed' && st !== 'fixed') continue;
      const normStatus: Vulnerability['status'] = 'Fixed';
      const pKey = (t.project || '').toLowerCase().trim();
      const aKey = (t.application || '').toLowerCase().trim();
      if (!showDecommissioned && (decommAppNames.has(pKey) || decommAppNames.has(aKey))) continue;
      if (applicationFilter && applicationFilter !== 'all' && pKey !== applicationFilter.toLowerCase().trim()) continue;
      if (appFilter && appFilter !== 'all' && aKey !== appFilter.toLowerCase().trim()) continue;
      const key = `${(t.cve || '').toUpperCase()}|${pKey}|${aKey}`;
      if (existingKeys.has(key)) continue;
      existingKeys.add(key);
      out.push({
        id: `triage::${t.cve}::${t.project || 'noproj'}::${t.application || 'noapp'}`,
        cve: t.cve,
        name: t.cve,
        package: (t.justification || '').match(/\(([^)]+)\s+resolved\)/i)?.[1] || 'Remediated package',
        version: 'Fixed',
        project: t.project || 'Default',
        application: t.application || t.project || 'Service',
        cvss: 0,
        epss: 0,
        severity: 'Medium',
        status: normStatus,
        fixVersion: 'Upgraded',
        age: 'Fixed',
        description: t.justification || 'Automatically closed after remediation scan.',
        cwe: 'CWE-20',
        publishedDate: t.updated_at || '',
        vexStatus: (t.vex_status as Vulnerability['vexStatus']) || 'fixed',
        vectorString: '',
        exploitAvailable: false,
        affectedVersions: '',
        ecosystem: 'npm',
        purl: '',
        direct: true,
        dependencyPath: `${t.project || 'Project'} > ${t.application || 'Module'}`,
        source: 'OSV',
        ticketId: t.ticket_id || '',
        firstDetected: t.updated_at || '',
        lastDetected: t.updated_at || '',
        sbomVersion: '',
        scanVersion: 'Latest',
        statusChanges: normStatus,
        justification: t.justification || '',
        owner: t.owner || 'SYSTEM_AUTO_CLOSURE',
      });
    }
    return out;
  }, [triageRecords, projectScopedVulns, scanFilter, showDecommissioned, decommAppNames, applicationFilter, appFilter]);

  // Pre-severity filtered list (used for fallback severity counters and CSV export)
  const preSeverityFiltered = useMemo(() => {
    const sf = statusFilter.toLowerCase();
    const includeAutoClosedTriage = sf === 'all' || sf === 'resolved' || sf === 'closed' || sf === 'fixed';
    const sourceList = includeAutoClosedTriage
      ? [...projectScopedVulns, ...autoClosedFromTriage]
      : projectScopedVulns;
    return sourceList.filter((v) => {
      const q = searchQuery.toLowerCase().trim();
      const matchesSearch =
        !q ||
        v.cve.toLowerCase().includes(q) ||
        (v.name && v.name.toLowerCase().includes(q)) ||
        (v.application && v.application.toLowerCase().includes(q)) ||
        v.package.toLowerCase().includes(q) ||
        v.project.toLowerCase().includes(q) ||
        v.description.toLowerCase().includes(q);

      const vs = (v.status || 'Open').toLowerCase();
      const matchesStatus =
        sf === 'all' ||
        vs === sf ||
        (sf === 'fixed' && (vs === 'resolved' || vs === 'fixed')) ||
        ((sf === 'closed' || sf === 'close') && (vs === 'closed' || vs === 'resolved')) ||
        (sf === 'accepted' && (vs === 'accepted' || vs === 'risk accepted')) ||
        (sf === 'resolved' && (vs === 'resolved' || vs === 'closed' || vs === 'fixed'));

      const matchesVex =
        vexFilter === 'All' || v.vexStatus.toLowerCase() === vexFilter.toLowerCase();

      return matchesSearch && matchesStatus && matchesVex;
    });
  }, [projectScopedVulns, autoClosedFromTriage, searchQuery, statusFilter, vexFilter]);

  const criticalCount = useMemo(
    () => (serverPageData ? serverPageData.summary.critical : preSeverityFiltered.filter((v) => v.severity === 'Critical').length),
    [serverPageData, preSeverityFiltered],
  );
  const highCount = useMemo(
    () => (serverPageData ? serverPageData.summary.high : preSeverityFiltered.filter((v) => v.severity === 'High').length),
    [serverPageData, preSeverityFiltered],
  );
  const mediumCount = useMemo(
    () => (serverPageData ? serverPageData.summary.medium : preSeverityFiltered.filter((v) => v.severity === 'Medium').length),
    [serverPageData, preSeverityFiltered],
  );
  const lowCount = useMemo(
    () => (serverPageData ? serverPageData.summary.low : preSeverityFiltered.filter((v) => v.severity === 'Low').length),
    [serverPageData, preSeverityFiltered],
  );

  // Filtered Vulnerabilities
  const filtered = useMemo(() => {
    if (selectedSeverity === 'All') return preSeverityFiltered;
    return preSeverityFiltered.filter(
      (v) => v.severity.toLowerCase() === selectedSeverity.toLowerCase(),
    );
  }, [preSeverityFiltered, selectedSeverity]);

  // Options for Application & Module dropdowns inside the Filters panel
  const filterApplicationOptions = useMemo(() => {
    const names = new Set<string>();
    (projects || []).forEach((p) => {
      const status = (p.lifecycleStatus || (p as any).lifecycle_status || '').toLowerCase().trim();
      if (!showDecommissioned && (status === 'decommissioned' || status === 'inactive')) return;
      if (p.name) names.add(p.name.trim());
    });
    (scansHistory || []).forEach((s) => {
      if (s.isBulkAggregate) return;
      const name = (s.targetProject || '').trim();
      if (!name) return;
      if (!showDecommissioned && decommAppNames.has(name.toLowerCase())) return;
      names.add(name);
    });
    return Array.from(names).sort((a, b) => a.localeCompare(b));
  }, [projects, scansHistory, showDecommissioned, decommAppNames]);

  const filterModuleOptions = useMemo(() => {
    const names = new Set<string>();
    const targetApp = applicationFilter !== 'all' ? applicationFilter.toLowerCase().trim() : '';
    (scansHistory || []).forEach((s) => {
      if (s.isBulkAggregate) return;
      const appName = (s.targetProject || '').trim();
      const modName = (s.appService || '').trim();
      if (!modName) return;
      if (!showDecommissioned && (decommAppNames.has(appName.toLowerCase()) || decommAppNames.has(modName.toLowerCase()))) return;
      if (targetApp && appName.toLowerCase() !== targetApp) return;
      names.add(modName);
    });
    (vulnerabilities || []).forEach((v) => {
      const appName = (v.project || '').trim();
      const modName = (v.application || '').trim();
      if (!modName) return;
      if (!showDecommissioned && (decommAppNames.has(appName.toLowerCase()) || decommAppNames.has(modName.toLowerCase()))) return;
      if (targetApp && appName.toLowerCase() !== targetApp) return;
      names.add(modName);
    });
    return Array.from(names).sort((a, b) => a.localeCompare(b));
  }, [scansHistory, vulnerabilities, applicationFilter, showDecommissioned, decommAppNames]);

  // Reset to page 1 whenever filters or search query change
  useEffect(() => {
    setCurrentPage(1);
  }, [searchQuery, selectedSeverity, statusFilter, vexFilter, applicationFilter, appFilter, scanFilter, sortBy, sortDir, showDecommissioned]);

  // Pagination calculations (prefer server-side totals & slices when available)
  const totalItems = serverPageData ? serverPageData.total : filtered.length;
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
  const safeCurrentPage = Math.min(Math.max(1, currentPage), totalPages);
  const startIndex = (safeCurrentPage - 1) * pageSize;
  const endIndex = Math.min(startIndex + pageSize, totalItems);
  const paginatedVulnerabilities = serverPageData
    ? serverPageData.items
    : filtered.slice(startIndex, endIndex);

  // SC-03: Fetch occurrence statistics for paginated vulnerabilities
  useEffect(() => {
    if (!paginatedVulnerabilities || paginatedVulnerabilities.length === 0) return;
    const uniquePackages = Array.from(
      new Set(paginatedVulnerabilities.map((v) => (v.package || '').trim()).filter(Boolean))
    );
    let isMounted = true;

    uniquePackages.forEach(async (pkgName) => {
      const key = pkgName.toLowerCase();
      if (occurrenceStats[key]) return;

      try {
        const res = await getPackageOccurrences(pkgName);
        if (isMounted && res && res.occurrence_count > 0) {
          setOccurrenceStats((prev) => ({
            ...prev,
            [key]: {
              count: res.occurrence_count,
              appsCount: res.applications_count,
              modulesCount: res.modules_count,
            },
          }));
          return;
        }
      } catch {
        // Fall through to local fallback
      }

      if (isMounted) {
        const localMatches = (components || []).filter(
          (c) => c.name.toLowerCase() === key
        );
        const apps = new Set(localMatches.map((c) => c.project));
        setOccurrenceStats((prev) => ({
          ...prev,
          [key]: {
            count: Math.max(localMatches.length, 1),
            appsCount: Math.max(apps.size, 1),
            modulesCount: Math.max(apps.size, 1),
          },
        }));
      }
    });

    return () => {
      isMounted = false;
    };
  }, [paginatedVulnerabilities, components, occurrenceStats]);

  const handleOpenOccurrenceDrawer = async (pkgName: string, purl?: string, currentVuln?: Vulnerability) => {
    setSelectedPackageForDrawer(pkgName);
    setLoadingDrawer(true);
    setDrawerFilter('');

    try {
      const res = await getPackageOccurrences(pkgName, purl);
      if (res && res.usages && res.usages.length > 0) {
        setDrawerData(res);
        setLoadingDrawer(false);
        return;
      }
    } catch {
      // API call failed; fall through to local fallback
    }

    const localMatches = (components || []).filter(
      (comp) => comp.name.toLowerCase() === pkgName.toLowerCase()
    );
    const usages: PackageOccurrenceUsage[] = localMatches.map((m) => ({
      application_id: m.project,
      application_name: m.project,
      module_id: (m as any).module || (m as any).application || m.project,
      module_name: (m as any).module || (m as any).application || 'Default Module',
      repository_url: '',
      branch: 'main',
      package_location: (m as any).sourceManifest || (m as any).packageLocation || 'package.json',
      direct_dependency: (m as any).direct ?? m.directDependency ?? true,
      scope: (m as any).scope || 'runtime',
      detection_method: 'Manifest / Lockfile',
      confidence: 1.0,
      version: m.version,
      purl: m.purl || `pkg:npm/${m.name}@${m.version}`,
      first_detected_at: null,
      last_detected_at: null,
      status: 'Active',
    }));

    setDrawerData({
      package_name: pkgName,
      occurrence_count: Math.max(usages.length, 1),
      applications_count: Math.max(new Set(usages.map((u) => u.application_name)).size, 1),
      modules_count: Math.max(new Set(usages.map((u) => u.module_name)).size, 1),
      usages: usages.length > 0 ? usages : [
        {
          application_id: currentVuln?.project || 'Project',
          application_name: currentVuln?.project || 'Project',
          module_id: currentVuln?.application || currentVuln?.project || 'Module',
          module_name: currentVuln?.application || 'Main',
          repository_url: '',
          branch: 'main',
          package_location: 'package.json',
          direct_dependency: currentVuln?.direct ?? true,
          scope: 'runtime',
          detection_method: 'CycloneDX',
          confidence: 1.0,
          version: currentVuln?.version || currentVuln?.affectedVersions || '1.0.0',
          purl: currentVuln?.purl || '',
          first_detected_at: currentVuln?.firstDetected || null,
          last_detected_at: currentVuln?.lastDetected || null,
          status: 'Active',
        },
      ],
    });
    setLoadingDrawer(false);
  };

  const filteredUsages = useMemo(() => {
    if (!drawerData?.usages) return [];
    if (!drawerFilter.trim()) return drawerData.usages;
    const q = drawerFilter.toLowerCase();
    return drawerData.usages.filter((u) =>
      (u.application_name || '').toLowerCase().includes(q) ||
      (u.module_name || '').toLowerCase().includes(q) ||
      (u.version || '').toLowerCase().includes(q) ||
      (u.package_location || '').toLowerCase().includes(q) ||
      (u.scope || '').toLowerCase().includes(q)
    );
  }, [drawerData, drawerFilter]);

  // Helper for CSV escaping
  const csvEscape = (val: unknown) => {
    if (val === null || val === undefined) return '""';
    const str = String(val).replace(/"/g, '""');
    return `"${str}"`;
  };

  const getRecommendedAction = (v: Vulnerability) => {
    if (v.patchRecommendation) return v.patchRecommendation;
    if (v.fixVersion && v.fixVersion !== '*' && v.fixVersion !== 'None' && v.fixVersion !== 'None available') {
      return `Upgrade to version ${v.fixVersion} or later.`;
    }
    return 'No patch currently released by maintainers. Review workaround or isolate dependency.';
  };

  const fetchAllFilteredVulnerabilities = async (): Promise<Vulnerability[]> => {
    try {
      const res = await listScopedVulnerabilities({
        scope: 'latest',
        scanId: scanFilter && scanFilter !== 'all' ? scanFilter : undefined,
        application: applicationFilter !== 'all' ? applicationFilter : undefined,
        module: appFilter !== 'all' ? appFilter : undefined,
        severity: selectedSeverity !== 'All' ? selectedSeverity : undefined,
        status: statusFilter !== 'All' ? statusFilter : undefined,
        vexStatus: vexFilter !== 'All' ? vexFilter : undefined,
        q: debouncedSearchQuery.trim() || undefined,
        sortBy,
        sortDir,
        include_decommissioned: showDecommissioned,
        include_fixed: statusFilter === 'All' || statusFilter === 'Fixed',
      });
      if (res?.items && res.items.length > 0) return res.items;
    } catch {
      // Fallback to locally filtered dataset when offline
    }
    return filtered;
  };

  // CSV Export with all comprehensive vulnerability details
  const handleExportCsv = async () => {
    setExportMenuOpen(false);
    const exportItems = await fetchAllFilteredVulnerabilities();
    if (exportItems.length === 0) {
      addToast({ type: 'warning', title: 'No Data to Export', message: 'No vulnerabilities match the current filter.' });
      return;
    }
    const headers = [
      // 1. Vulnerability Details
      'CVE ID',
      'Vulnerability Name',
      'Application',
      'Modules',
      'Description',
      'Severity',
      'CVSS Score',
      'CVSS Vector',
      'Vulnerability Source',
      'Published Date',
      // 2. Affected Component
      'Component Name',
      'Current Version',
      'Ecosystem',
      'PURL / CPE',
      'Direct / Transitive',
      'Dependency Path',
      // 3. Remediation
      'Fixed Version',
      'Recommended Action',
      'Business Owner',
      'Technical Owner',
      'VEX Status',
      // 4. History
      'First Detected',
      'Last Detected',
      'Status Changes',
    ];
    const rows = exportItems.map((v) => [
      // 1. Vulnerability Details
      csvEscape(v.cve),
      csvEscape(v.name || v.description?.split('.')[0] || v.cve),
      csvEscape(v.project),
      csvEscape(v.application || v.project),
      csvEscape(v.description || ''),
      csvEscape(v.severity),
      csvEscape(v.cvss !== undefined ? v.cvss.toFixed(1) : '0.0'),
      csvEscape(v.vectorString || 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'),
      csvEscape(v.source || 'mitre'),
      csvEscape(v.publishedDate || '2026-10-13'),
      // 2. Affected Component
      csvEscape(v.package),
      csvEscape(v.version || v.affectedVersions || ''),
      csvEscape(v.ecosystem || 'npm'),
      csvEscape(v.purl || (v.package ? `pkg:${v.ecosystem || 'npm'}/${v.package}@${v.version || '0.0.0'}` : '')),
      csvEscape(v.direct ? 'Direct' : 'Transitive'),
      csvEscape(v.dependencyPath || `${v.project} > ${v.package}`),
      // 3. Remediation
      csvEscape(v.fixVersion && v.fixVersion !== '*' ? v.fixVersion : 'None available'),
      csvEscape(getRecommendedAction(v)),
      csvEscape(resolveBizOwner(v)),
      csvEscape(resolveTechOwner(v)),
      csvEscape(v.vexStatus || 'affected'),
      // 4. History
      csvEscape(v.firstDetected || '2026-10-13 10:00 AM'),
      csvEscape(v.lastDetected || '2026-10-13 10:00 AM'),
      csvEscape(v.statusChanges || v.status),
    ]);
    const csvContent = '\uFEFF' + [headers.join(','), ...rows.map((r) => r.join(','))].join('\r\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.setAttribute('href', url);
    link.setAttribute('download', `vulnerabilities-${new Date().toISOString().slice(0, 10)}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    addToast({
      type: 'success',
      title: 'Export Successful',
      message: `Exported ${exportItems.length} vulnerabilities with full details to CSV.`,
    });
  };

  // OpenVEX v0.2.0 JSON Export
  const handleExportVexJson = async () => {
    setExportMenuOpen(false);
    const exportItems = await fetchAllFilteredVulnerabilities();
    if (exportItems.length === 0) {
      addToast({ type: 'warning', title: 'No Data to Export', message: 'No vulnerabilities match the current filter.' });
      return;
    }

    const toOpenVexStatus = (v: Vulnerability): 'affected' | 'fixed' | 'not_affected' | 'under_investigation' => {
      const vex = (v.vexStatus || '').toLowerCase().trim();
      const st = (v.status || '').toLowerCase().trim();
      if (vex === 'fixed' || st === 'fixed') return 'fixed';
      if (vex === 'not_affected' || st === 'accepted') return 'not_affected';
      if (vex === 'under_investigation') return 'under_investigation';
      return 'affected';
    };

    const seenKeys = new Set<string>();
    const statements = exportItems.reduce<Array<{
      vulnerability: { name: string };
      products: Array<{ '@id': string }>;
      status: 'affected' | 'fixed' | 'not_affected' | 'under_investigation';
      justification?: string;
    }>>((acc, v) => {
      const cveName = (v.cve || '').trim();
      const purl =
        (v.purl || '').trim() ||
        `pkg:${(v.ecosystem || 'npm').toLowerCase()}/${v.package}${v.version ? `@${v.version}` : ''}`;
      const status = toOpenVexStatus(v);
      const dedupKey = `${cveName.toUpperCase()}|${purl}|${status}`;
      if (seenKeys.has(dedupKey)) return acc;
      seenKeys.add(dedupKey);

      const statement: {
        vulnerability: { name: string };
        products: Array<{ '@id': string }>;
        status: 'affected' | 'fixed' | 'not_affected' | 'under_investigation';
        justification?: string;
      } = {
        vulnerability: { name: cveName },
        products: [{ '@id': purl }],
        status,
      };
      if (status === 'not_affected' && v.justification?.trim()) {
        statement.justification = v.justification.trim();
      }
      acc.push(statement);
      return acc;
    }, []);

    const vexDoc = {
      '@context': 'https://openvex.dev/ns/v0.2.0',
      author: 'admin',
      timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      version: 1,
      statements,
    };

    const scopeSlug =
      applicationFilter !== 'all'
        ? applicationFilter.toLowerCase().replace(/[^a-z0-9_-]+/g, '-')
        : 'all';
    const blob = new Blob([JSON.stringify(vexDoc, null, 2)], { type: 'application/json;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.setAttribute('href', url);
    link.setAttribute('download', `vex-report-${scopeSlug}-${new Date().toISOString().slice(0, 10)}.json`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    addToast({
      type: 'success',
      title: 'VEX Report Exported',
      message: `Exported ${statements.length} OpenVEX statement(s) to JSON.`,
    });
  };

  // Helper renderers
  const renderSeverityBadge = (severity: Severity) => {
    switch (severity) {
      case 'Critical':
        return (
          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10px] font-bold bg-rose-50 text-rose-700 dark:bg-rose-950/60 dark:text-rose-300 border border-rose-200/80 dark:border-rose-900/50">
            <span className="w-1.5 h-1.5 rounded-full bg-rose-500" />
            Critical
          </span>
        );
      case 'High':
        return (
          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10px] font-bold bg-orange-50 text-orange-700 dark:bg-orange-950/60 dark:text-orange-300 border border-orange-200/80 dark:border-orange-900/50">
            <span className="w-1.5 h-1.5 rounded-full bg-orange-500" />
            High
          </span>
        );
      case 'Medium':
        return (
          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10px] font-bold bg-amber-50 text-amber-700 dark:bg-amber-950/60 dark:text-amber-300 border border-amber-200/80 dark:border-amber-900/50">
            <span className="w-1.5 h-1.5 rounded-full bg-amber-500" />
            Medium
          </span>
        );
      case 'Low':
      default:
        return (
          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10px] font-bold bg-sky-50 text-sky-700 dark:bg-sky-950/60 dark:text-sky-300 border border-sky-200/80 dark:border-sky-900/50">
            <span className="w-1.5 h-1.5 rounded-full bg-sky-500" />
            Low
          </span>
        );
    }
  };

  const renderCvssScore = (cvss: number) => {
    let colorClass = 'text-sky-600 dark:text-sky-400';
    if (cvss >= 9.0) colorClass = 'text-rose-600 dark:text-rose-400';
    else if (cvss >= 7.0) colorClass = 'text-orange-600 dark:text-orange-400';
    else if (cvss >= 4.0) colorClass = 'text-amber-600 dark:text-amber-400';

    return <span className={`font-mono font-bold text-xs ${colorClass}`}>{cvss.toFixed(1)}</span>;
  };

  const renderStatusBadge = (status: string, v?: Vulnerability) => {
    if (v && ((status === 'Closed' || status === 'Resolved' || status === 'Fixed') &&
      ((v.justification && v.justification.toLowerCase().includes('auto-closed')) || (v as any).owner === 'SYSTEM_AUTO_CLOSURE'))) {
      return (
        <span
          className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10px] font-semibold bg-purple-50 text-purple-700 dark:bg-purple-950/60 dark:text-purple-300 border border-purple-200/80 dark:border-purple-900/50"
          title={v.justification || 'Automatically closed by remediation in subsequent scan'}
        >
          <span className="w-1.5 h-1.5 rounded-full bg-purple-500" />
          Auto-Closed
        </span>
      );
    }
    switch (status) {
      case 'Closed':
      case 'Resolved':
      case 'Fixed':
        return (
          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300 border border-emerald-200/80 dark:border-emerald-900/50">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
            {status}
          </span>
        );
      case 'Accepted':
      case 'Risk Accepted':
        return (
          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10px] font-semibold bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300 border border-blue-200/80 dark:border-blue-900/50">
            <span className="w-1.5 h-1.5 rounded-full bg-blue-500" />
            Accepted
          </span>
        );
      case 'In Progress':
        return (
          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10px] font-semibold bg-indigo-50 text-indigo-700 dark:bg-indigo-950/60 dark:text-indigo-300 border border-indigo-200/80 dark:border-indigo-900/50 whitespace-nowrap">
            <span className="w-1.5 h-1.5 rounded-full bg-indigo-500" />
            In Progress
          </span>
        );
      case 'Open':
      default:
        return (
          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10px] font-semibold bg-rose-50 text-rose-700 dark:bg-rose-950/60 dark:text-rose-300 border border-rose-200/80 dark:border-rose-900/50">
            <span className="w-1.5 h-1.5 rounded-full bg-rose-500" />
            Open
          </span>
        );
    }
  };

  const renderVexBadge = (vex: VexStatus) => {
    switch (vex) {
      case 'affected':
        return (
          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10px] font-semibold bg-rose-50 text-rose-700 dark:bg-rose-950/60 dark:text-rose-300 border border-rose-200/80 dark:border-rose-900/50">
            <span className="w-1.5 h-1.5 rounded-full bg-rose-500" />
            Affected
          </span>
        );
      case 'not_affected':
        return (
          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300 border border-emerald-200/80 dark:border-emerald-900/50 whitespace-nowrap">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
            Not Affected
          </span>
        );
      case 'fixed':
        return (
          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10px] font-semibold bg-sky-50 text-sky-700 dark:bg-sky-950/60 dark:text-sky-300 border border-sky-200/80 dark:border-sky-900/50">
            <span className="w-1.5 h-1.5 rounded-full bg-sky-500" />
            Fixed
          </span>
        );
      case 'under_investigation':
      default:
        return (
          <span
            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10px] font-semibold bg-amber-50 text-amber-700 dark:bg-amber-950/60 dark:text-amber-300 border border-amber-200/80 dark:border-amber-900/50 whitespace-nowrap"
            title="Under Investigation"
          >
            <span className="w-1.5 h-1.5 rounded-full bg-amber-500" />
            Investigating
          </span>
        );
    }
  };

  return (
    <div className="space-y-4 animate-fadeIn pb-14">
      {/* Top Container with No Blank Space Above Metric Boxes */}
      <div className="bg-white dark:bg-[#111827] border border-gray-200 dark:border-gray-800 rounded-2xl p-4 sm:p-5 shadow-2xs space-y-4">
        {/* Project / Single Scan Scope Dropdown Row */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
          {applicationFilter !== 'all' || appFilter !== 'all' || scanFilter !== 'all' ? (
            <div className="flex items-center gap-2 px-3 py-1.5 bg-blue-50 dark:bg-blue-950/50 border border-blue-200 dark:border-blue-800/80 rounded-xl text-xs text-blue-900 dark:text-blue-200 max-w-full overflow-hidden">
              <span className="w-2 h-2 rounded-full bg-blue-500 animate-pulse shrink-0" />
              <span className="truncate">
                {scanFilter !== 'all' ? (
                  <>
                    Filtered by version: <strong className="font-bold">{activeScanName}</strong>
                  </>
                ) : appFilter !== 'all' ? (
                  <>
                    Filtered by module: <strong className="font-bold">{activeScanName}</strong>
                  </>
                ) : (
                  <>
                    Filtered by application: <strong className="font-bold">{applicationFilter}</strong>
                  </>
                )}
              </span>
              <button
                type="button"
                onClick={() => handleScopeChange('all')}
                className="ml-auto sm:ml-1 text-blue-600 hover:text-blue-800 dark:text-blue-400 dark:hover:text-blue-200 cursor-pointer font-bold text-xs shrink-0"
                title="Reset to all applications and modules"
              >
                ✕
              </button>
            </div>
          ) : (
            <div />
          )}

          <div className="flex items-center gap-2.5 self-end sm:self-auto flex-wrap">
            <label className="inline-flex items-center gap-1.5 text-xs text-gray-600 dark:text-gray-300 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={showDecommissioned}
                onChange={(e) => setShowDecommissioned(e.target.checked)}
                className="rounded border-gray-300 dark:border-gray-600 text-blue-600 focus:ring-blue-500 w-3.5 h-3.5"
              />
              <span>Show decommissioned</span>
            </label>

            <ScopeSelector
              value={{ project: applicationFilter, app: appFilter, scan: scanFilter }}
              onChange={handleScopeChange}
              projects={projects}
              vulnerabilities={vulnerabilities}
              scansHistory={scansHistory}
              loadingScan={loadingScanScope}
            />
          </div>
        </div>

        {/* 5 Severity Metric Cards directly below (NO blank space above) */}
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 pt-1">
          {/* Card 1: ALL SEVERITIES */}
          <div
            onClick={() => setSelectedSeverity('All')}
            className={`p-3.5 rounded-xl border transition-all cursor-pointer ${selectedSeverity === 'All'
              ? 'border-blue-600 bg-blue-50/40 dark:bg-blue-950/30 ring-2 ring-blue-500/20 shadow-xs'
              : 'border-gray-200 dark:border-gray-800 bg-gray-50/60 dark:bg-gray-800/40 hover:border-gray-300 dark:hover:border-gray-700'
              }`}
          >
            <div className="flex items-center gap-1.5 mb-1.5">
              <span className="w-2 h-2 rounded-full bg-gray-400 dark:bg-gray-500" />
              <span className="text-[10px] font-bold text-gray-500 dark:text-gray-400 uppercase tracking-wider block">
                ALL SEVERITIES
              </span>
            </div>
            <span className="text-2xl font-black text-gray-900 dark:text-white font-mono block">
              {projectScopedVulns.length}
            </span>
          </div>

          {/* Card 2: CRITICAL */}
          <div
            onClick={() => setSelectedSeverity('Critical')}
            className={`p-3.5 rounded-xl border transition-all cursor-pointer ${selectedSeverity === 'Critical'
              ? 'border-rose-600 bg-rose-50/90 dark:bg-rose-950/60 ring-2 ring-rose-500/20 shadow-xs'
              : 'border-rose-200/80 dark:border-rose-900/40 bg-rose-50/30 dark:bg-rose-950/20 hover:border-rose-400 dark:hover:border-rose-800'
              }`}
          >
            <div className="flex items-center gap-1.5 mb-1.5">
              <span className="w-2 h-2 rounded-full bg-rose-500" />
              <span className="text-[10px] font-bold text-rose-600 dark:text-rose-400 uppercase tracking-wider block">
                CRITICAL
              </span>
            </div>
            <span className="text-2xl font-black text-rose-600 dark:text-rose-400 font-mono block">
              {criticalCount}
            </span>
          </div>

          {/* Card 3: HIGH */}
          <div
            onClick={() => setSelectedSeverity('High')}
            className={`p-3.5 rounded-xl border transition-all cursor-pointer ${selectedSeverity === 'High'
              ? 'border-orange-600 bg-orange-50/90 dark:bg-orange-950/60 ring-2 ring-orange-500/20 shadow-xs'
              : 'border-orange-200/80 dark:border-orange-900/40 bg-orange-50/30 dark:bg-orange-950/20 hover:border-orange-400 dark:hover:border-orange-800'
              }`}
          >
            <div className="flex items-center gap-1.5 mb-1.5">
              <span className="w-2 h-2 rounded-full bg-orange-500" />
              <span className="text-[10px] font-bold text-orange-600 dark:text-orange-400 uppercase tracking-wider block">
                HIGH
              </span>
            </div>
            <span className="text-2xl font-black text-orange-600 dark:text-orange-400 font-mono block">
              {highCount}
            </span>
          </div>

          {/* Card 4: MEDIUM */}
          <div
            onClick={() => setSelectedSeverity('Medium')}
            className={`p-3.5 rounded-xl border transition-all cursor-pointer ${selectedSeverity === 'Medium'
              ? 'border-amber-600 bg-amber-50/90 dark:bg-amber-950/60 ring-2 ring-amber-500/20 shadow-xs'
              : 'border-amber-200/80 dark:border-amber-900/40 bg-amber-50/30 dark:bg-amber-950/20 hover:border-amber-400 dark:hover:border-amber-800'
              }`}
          >
            <div className="flex items-center gap-1.5 mb-1.5">
              <span className="w-2 h-2 rounded-full bg-amber-500" />
              <span className="text-[10px] font-bold text-amber-600 dark:text-amber-400 uppercase tracking-wider block">
                MEDIUM
              </span>
            </div>
            <span className="text-2xl font-black text-amber-600 dark:text-amber-400 font-mono block">
              {mediumCount}
            </span>
          </div>

          {/* Card 5: LOW */}
          <div
            onClick={() => setSelectedSeverity('Low')}
            className={`p-3.5 rounded-xl border transition-all cursor-pointer ${selectedSeverity === 'Low'
              ? 'border-sky-600 bg-sky-50/90 dark:bg-sky-950/60 ring-2 ring-sky-500/20 shadow-xs'
              : 'border-sky-200/80 dark:border-sky-900/40 bg-sky-50/30 dark:bg-sky-950/20 hover:border-sky-400 dark:hover:border-sky-800'
              }`}
          >
            <div className="flex items-center gap-1.5 mb-1.5">
              <span className="w-2 h-2 rounded-full bg-sky-500" />
              <span className="text-[10px] font-bold text-sky-600 dark:text-sky-400 uppercase tracking-wider block">
                LOW
              </span>
            </div>
            <span className="text-2xl font-black text-sky-600 dark:text-sky-400 font-mono block">
              {lowCount}
            </span>
          </div>
        </div>
      </div>

      {/* Search and Action Bar */}
      <div className="bg-white dark:bg-[#111827] border border-gray-200 dark:border-gray-800 rounded-2xl p-3 sm:p-3.5 shadow-2xs space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          {/* Search Input */}
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-gray-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search CVE identifier, application, component, project, or description..."
              className="w-full text-xs pl-9 pr-3 py-2 rounded-xl border border-gray-200 dark:border-gray-700 bg-gray-50/70 dark:bg-gray-800/60 text-gray-900 dark:text-white placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500 transition-all"
            />
          </div>

          {/* Action Buttons */}
          <div className="flex items-center gap-2 self-end sm:self-auto shrink-0 flex-wrap">
            {/* Filters Button */}
            <button
              type="button"
              onClick={() => setShowFiltersPanel(!showFiltersPanel)}
              className={`px-3 py-2 text-xs font-semibold rounded-xl border transition-all inline-flex items-center gap-1.5 cursor-pointer ${showFiltersPanel || selectedSeverity !== 'All' || statusFilter !== 'All' || vexFilter !== 'All' || applicationFilter !== 'all' || appFilter !== 'all'
                ? 'bg-blue-50 dark:bg-blue-950/60 border-blue-300 dark:border-blue-800 text-blue-600 dark:text-blue-400'
                : 'bg-white dark:bg-gray-800 border-gray-200 dark:border-gray-700 text-gray-700 dark:text-gray-300 hover:bg-gray-50 dark:hover:bg-gray-700'
                }`}
            >
              <Filter className="w-3.5 h-3.5" />
              <span>Filters</span>
            </button>

            {/* Export Dropdown (CSV & VEX Report JSON) */}
            <div className="relative" ref={exportMenuRef}>
              <button
                type="button"
                onClick={() => setExportMenuOpen((prev) => !prev)}
                className="px-3.5 py-2 text-xs font-semibold rounded-xl bg-blue-50 dark:bg-blue-950/60 border border-blue-200 dark:border-blue-800 text-blue-600 dark:text-blue-400 hover:bg-blue-100 dark:hover:bg-blue-900/60 transition-all inline-flex items-center gap-1.5 cursor-pointer shadow-2xs"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export</span>
                <ChevronDown className="w-3 h-3" />
              </button>

              {exportMenuOpen && (
                <div className="absolute right-0 mt-1.5 w-48 rounded-xl bg-white dark:bg-[#111827] border border-gray-200 dark:border-gray-700 shadow-lg py-1 z-30">
                  <button
                    type="button"
                    onClick={handleExportCsv}
                    className="w-full px-3.5 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-200 hover:bg-blue-50 dark:hover:bg-blue-950/50 hover:text-blue-600 dark:hover:text-blue-400 flex items-center gap-2 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Export CSV</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleExportVexJson}
                    className="w-full px-3.5 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-200 hover:bg-blue-50 dark:hover:bg-blue-950/50 hover:text-blue-600 dark:hover:text-blue-400 flex items-center gap-2 cursor-pointer"
                  >
                    <FileJson className="w-3.5 h-3.5" />
                    <span>VEX Report (JSON)</span>
                  </button>
                </div>
              )}
            </div>

            {/* Showing Count */}
            <span className="text-xs text-gray-500 dark:text-gray-400 pl-1 shrink-0">
              Showing <strong className="text-gray-900 dark:text-white">{totalItems === 0 ? 0 : `${startIndex + 1}–${endIndex}`}</strong> of <strong className="text-gray-900 dark:text-white">{totalItems}</strong> CVEs
            </span>
          </div>
        </div>

        {/* Expandable Advanced Filter Options */}
        {showFiltersPanel && (
          <div className="pt-3 border-t border-gray-100 dark:border-gray-800 flex items-center gap-3 flex-wrap text-xs">
            <div className="flex items-center gap-1.5">
              <span className="text-gray-400 font-medium">Severity:</span>
              <select
                value={selectedSeverity}
                onChange={(e) => setSelectedSeverity(e.target.value)}
                className="px-2.5 py-1 bg-gray-50 dark:bg-gray-800 border border-gray-200 dark:border-gray-700 rounded-lg text-gray-800 dark:text-gray-200 cursor-pointer focus:outline-none"
              >
                <option value="All">All Severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </div>

            <div className="flex items-center gap-1.5">
              <span className="text-gray-400 font-medium">Status:</span>
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="px-2.5 py-1 bg-gray-50 dark:bg-gray-800 border border-gray-200 dark:border-gray-700 rounded-lg text-gray-800 dark:text-gray-200 cursor-pointer focus:outline-none"
              >
                <option value="All">All Status</option>
                <option value="Open">Open</option>
                <option value="Fixed">Fixed</option>
                <option value="Accepted">Accepted</option>
              </select>
            </div>

            {/* <div className="flex items-center gap-1.5">
              <span className="text-gray-400 font-medium">Application:</span>
              <select
                value={applicationFilter}
                onChange={(e) => {
                  const val = e.target.value;
                  handleScopeChange({ project: val, app: 'all', scan: 'all' });
                }}
                className="px-2.5 py-1 bg-gray-50 dark:bg-gray-800 border border-gray-200 dark:border-gray-700 rounded-lg text-gray-800 dark:text-gray-200 cursor-pointer focus:outline-none max-w-[180px]"
              >
                <option value="all">All Applications</option>
                {filterApplicationOptions.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex items-center gap-1.5">
              <span className="text-gray-400 font-medium">Module:</span>
              <select
                value={appFilter}
                onChange={(e) => {
                  const val = e.target.value;
                  handleScopeChange({ project: applicationFilter, app: val, scan: 'all' });
                }}
                className="px-2.5 py-1 bg-gray-50 dark:bg-gray-800 border border-gray-200 dark:border-gray-700 rounded-lg text-gray-800 dark:text-gray-200 cursor-pointer focus:outline-none max-w-[180px]"
              >
                <option value="all">All Modules</option>
                {filterModuleOptions.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </div> */}

            <div className="flex items-center gap-1.5">
              <span className="text-gray-400 font-medium">VEX:</span>
              <select
                value={vexFilter}
                onChange={(e) => setVexFilter(e.target.value)}
                className="px-2.5 py-1 bg-gray-50 dark:bg-gray-800 border border-gray-200 dark:border-gray-700 rounded-lg text-gray-800 dark:text-gray-200 cursor-pointer focus:outline-none"
              >
                <option value="All">All VEX</option>
                <option value="affected">Affected</option>
                <option value="not_affected">Not Affected</option>
                <option value="fixed">Fixed</option>
                <option value="under_investigation">Under Investigation</option>
              </select>
            </div>

            <div className="flex items-center gap-1.5">
              <span className="text-gray-400 font-medium">Sort:</span>
              <select
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value)}
                className="px-2.5 py-1 bg-gray-50 dark:bg-gray-800 border border-gray-200 dark:border-gray-700 rounded-lg text-gray-800 dark:text-gray-200 cursor-pointer focus:outline-none"
              >
                <option value="severity">Severity</option>
                <option value="cvss">CVSS Score</option>
                <option value="cve_id">CVE ID</option>
                <option value="package">Package</option>
                <option value="status">Status</option>
                <option value="completed_at">Detected Date</option>
              </select>
              <select
                value={sortDir}
                onChange={(e) => setSortDir(e.target.value as 'asc' | 'desc')}
                className="px-2 py-1 bg-gray-50 dark:bg-gray-800 border border-gray-200 dark:border-gray-700 rounded-lg text-gray-800 dark:text-gray-200 cursor-pointer focus:outline-none"
              >
                <option value="desc">Desc</option>
                <option value="asc">Asc</option>
              </select>
            </div>

            {(selectedSeverity !== 'All' || statusFilter !== 'All' || vexFilter !== 'All' || applicationFilter !== 'all' || appFilter !== 'all' || sortBy !== 'severity' || sortDir !== 'desc' || searchQuery) && (
              <button
                type="button"
                onClick={() => {
                  setSelectedSeverity('All');
                  setStatusFilter('All');
                  setVexFilter('All');
                  setSortBy('severity');
                  setSortDir('desc');
                  setSearchQuery('');
                  handleScopeChange('all');
                }}
                className="text-gray-400 hover:text-red-600 dark:hover:text-red-400 inline-flex items-center gap-1 ml-auto cursor-pointer"
              >
                <RotateCcw className="w-3 h-3" />
                <span>Reset Filters</span>
              </button>
            )}
          </div>
        )}
      </div>

      {/* Main Vulnerability Table */}
      <div className="bg-white dark:bg-[#111827] border border-gray-200 dark:border-gray-800 rounded-2xl shadow-2xs overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs min-w-[1150px]">
            <thead className="bg-gray-50/80 dark:bg-gray-800/70 text-[11px] font-bold text-gray-500 dark:text-gray-400 uppercase tracking-wider border-b border-gray-200 dark:border-gray-800">
              <tr>
                <th className="py-3 px-3">CVE ID</th>
                <th className="py-3 px-3">App</th>
                <th className="py-3 px-3">Vulnerability Name</th>
                <th className="py-3 px-3">Module</th>
                <th className="py-3 px-3">Ownership</th>
                <th className="py-3 px-2.5">Severity</th>
                <th className="py-3 px-2 text-center">CVSS Score</th>
                <th className="py-3 px-3">Component + Version</th>
                <th className="py-3 px-2 text-center">Occurrences</th>
                <th className="py-3 px-2.5">Status</th>
                <th className="py-3 px-2.5">VEX Status</th>
                <th className="py-3 px-2.5">Fixed Version</th>
                <th className="py-3 px-2 text-center">Actions</th>
              </tr>
            </thead>

            <tbody className="divide-y divide-gray-100 dark:divide-gray-800/60">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={13} className="py-16 text-center">
                    <div className="flex flex-col items-center justify-center max-w-md mx-auto space-y-3">
                      <div className="w-12 h-12 rounded-2xl bg-blue-50 dark:bg-blue-950/50 flex items-center justify-center text-blue-600 dark:text-blue-400 border border-blue-200/80 dark:border-blue-800/60 shadow-2xs">
                        <CheckCircle2 className="w-6 h-6" />
                      </div>
                      <div>
                        <h4 className="text-sm font-bold text-gray-900 dark:text-white">No Vulnerabilities Found</h4>
                        <p className="text-xs text-gray-500 dark:text-gray-400 mt-1 leading-relaxed">
                          All monitored software components are secure, or no vulnerability findings have been recorded yet for this project scope.
                        </p>
                      </div>
                      <div className="flex items-center gap-2 pt-1">
                        <button
                          type="button"
                          onClick={() => navigate('/security-scans/new')}
                          className="px-3.5 py-1.5 text-xs font-semibold bg-blue-600 hover:bg-blue-700 text-white rounded-xl shadow-2xs transition-colors cursor-pointer inline-flex items-center gap-1.5"
                        >
                          <span>Run Security Scan</span>
                          <ArrowRight className="w-3.5 h-3.5" />
                        </button>
                        {applicationFilter !== 'all' && (
                          <button
                            type="button"
                            onClick={() => handleScopeChange('all')}
                            className="px-3 py-1.5 text-xs font-semibold bg-gray-100 dark:bg-gray-800 text-gray-700 dark:text-gray-300 rounded-xl hover:bg-gray-200 dark:hover:bg-gray-700 transition-colors cursor-pointer"
                          >
                            View All Projects
                          </button>
                        )}
                      </div>
                    </div>
                  </td>
                </tr>
              ) : (
                paginatedVulnerabilities.map((v, idx) => {
                  const vulnName = v.name || extractVulnName(v.description, v.cwe || v.cve);
                  const appName = v.application || v.project || 'Service';

                  return (
                    <tr
                      key={`${v.id}-${idx}`}
                      onClick={() =>
                        navigate(`/vulnerabilities/${encodeURIComponent(v.cve)}`, {
                          state: { vulnerability: v },
                        })
                      }
                      className="hover:bg-blue-50/30 dark:hover:bg-blue-950/20 transition-colors cursor-pointer group"
                    >
                      {/* CVE ID */}
                      <td className="py-2 px-2 whitespace-nowrap">
                        <span className="font-mono font-bold text-blue-600 dark:text-blue-400 group-hover:underline">
                          {v.cve}
                        </span>
                      </td>

                      {/* App (was Project) */}
                      <td
                        className="py-2 px-2 whitespace-nowrap"
                        onClick={(e) => {
                          e.stopPropagation();
                          if (v.scanId) {
                            handleScopeChange(`scan:${v.scanId}:${v.project}:${v.application || ''}`);
                          } else {
                            handleScopeChange(`project:${v.project}`);
                          }
                        }}
                      >
                        <span
                          className="font-mono font-semibold text-blue-600 dark:text-blue-400 hover:underline cursor-pointer truncate max-w-[120px] block"
                          title={`Filter by app: ${v.project}`}
                        >
                          {v.project}
                        </span>
                      </td>

                      {/* Vulnerability Name (Explicit user request) */}
                      <td className="py-2 px-2 max-w-[140px] lg:max-w-[180px]">
                        <span
                          className="font-semibold text-gray-900 dark:text-white line-clamp-1 truncate block"
                          title={vulnName}
                        >
                          {vulnName}
                        </span>
                      </td>

                      {/* Module (was Application) */}
                      <td className="py-2 px-2 whitespace-nowrap">
                        <div className="flex items-center gap-1 text-gray-800 dark:text-gray-200">
                          <Box className="w-3 h-3 text-blue-500 shrink-0" />
                          <span className="font-medium text-xs truncate max-w-[110px]" title={v.application || appName}>
                            {v.application || appName}
                          </span>
                        </div>
                      </td>

                      {/* Ownership (Business Owner only) */}
                      <td className="py-2 px-2 whitespace-nowrap">
                        <span className="text-gray-700 dark:text-gray-300 font-medium text-xs truncate max-w-[120px] block" title={resolveBizOwner(v)}>
                          {resolveBizOwner(v)}
                        </span>
                      </td>

                      {/* Severity */}
                      <td className="py-2 px-1.5 whitespace-nowrap">
                        {renderSeverityBadge(v.severity)}
                      </td>

                      {/* CVSS Score */}
                      <td className="py-2 px-1.5 whitespace-nowrap text-center">
                        {renderCvssScore(v.cvss)}
                      </td>

                      {/* Component + Version */}
                      <td className="py-2 px-2 whitespace-nowrap">
                        <div>
                          <span className="font-mono font-semibold text-gray-900 dark:text-white block truncate max-w-[130px]">
                            {v.package}
                          </span>
                          <span className="font-mono text-[10px] text-gray-500 dark:text-gray-400 truncate max-w-[130px] block">
                            {v.version || v.affectedVersions || '—'}
                          </span>
                        </div>
                      </td>

                      {/* Occurrences (SC-03) */}
                      <td
                        className="py-2 px-1.5 whitespace-nowrap text-center"
                        onClick={(e) => e.stopPropagation()}
                      >
                        {(() => {
                          const stats = occurrenceStats[(v.package || '').toLowerCase()];
                          const localCount = (components || []).filter(
                            (c) => c.name.toLowerCase() === (v.package || '').toLowerCase()
                          ).length;
                          const count = stats?.count ?? (localCount > 0 ? localCount : 1);
                          const appsCount = stats?.appsCount ?? 1;

                          return (
                            <button
                              type="button"
                              onClick={() => handleOpenOccurrenceDrawer(v.package, v.purl, v)}
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[11px] font-semibold bg-indigo-50 dark:bg-indigo-950/60 text-indigo-700 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800/60 hover:bg-indigo-100 dark:hover:bg-indigo-900/60 transition-all cursor-pointer shadow-2xs group"
                              title={`View ${count} occurrence instance${count === 1 ? '' : 's'} across applications`}
                            >
                              <Layers className="w-3 h-3 text-indigo-500 group-hover:scale-110 transition-transform" />
                              <span className="font-mono font-bold">{count}</span>
                              {appsCount > 1 ? (
                                <span className="text-[9px] bg-indigo-200/60 dark:bg-indigo-900/60 px-1 py-0.2 rounded font-medium text-indigo-800 dark:text-indigo-200">
                                  {appsCount}a
                                </span>
                              ) : (
                                <span className="text-[9px] opacity-75">inst</span>
                              )}
                            </button>
                          );
                        })()}
                      </td>

                      {/* Status */}
                      <td className="py-2 px-1.5 whitespace-nowrap">
                        {renderStatusBadge(v.status, v)}
                      </td>

                      {/* VEX Status */}
                      <td className="py-2 px-1.5 whitespace-nowrap">
                        {renderVexBadge(v.vexStatus)}
                      </td>

                      {/* Fixed Version */}
                      <td className="py-2 px-1.5 whitespace-nowrap font-mono text-[11px] text-gray-700 dark:text-gray-300">
                        {v.fixVersion && v.fixVersion !== '*' ? v.fixVersion : '—'}
                      </td>

                      {/* Actions: View Details via Eye icon */}
                      <td
                        className="py-2 px-1 whitespace-nowrap text-center"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          type="button"
                          onClick={() =>
                            navigate(`/vulnerabilities/${encodeURIComponent(v.cve)}`, {
                              state: { vulnerability: v },
                            })
                          }
                          className="p-1.5 rounded-lg text-gray-500 hover:text-blue-600 hover:bg-blue-50 dark:hover:bg-blue-950/40 dark:text-gray-400 dark:hover:text-blue-300 transition-colors cursor-pointer"
                          title={`View details for ${v.cve}`}
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Systematic Pagination Controls (15, 20, 25, 50, 100) */}
        <div className="px-4 pb-4">
          <TablePagination
            currentPage={safeCurrentPage}
            totalItems={totalItems}
            pageSize={pageSize}
            pageSizeOptions={[15, 20, 25, 50, 100]}
            onPageChange={(page) => {
              setCurrentPage(page);
            }}
            onPageSizeChange={(size) => {
              setPageSize(size);
              setCurrentPage(1);
            }}
            itemLabel="vulnerabilities"
          />
        </div>
      </div>

      {/* SC-03: Package Occurrence Details Drawer */}
      {selectedPackageForDrawer && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/50 backdrop-blur-xs animate-fadeIn">
          {/* Backdrop dismiss */}
          <div
            className="absolute inset-0 cursor-pointer"
            onClick={() => setSelectedPackageForDrawer(null)}
          />
          <div className="relative bg-white dark:bg-[#111827] border-l border-gray-200 dark:border-gray-800 w-full max-w-2xl sm:max-w-3xl h-full shadow-2xl flex flex-col z-10 animate-in slide-in-from-right duration-200">
            {/* Drawer Header */}
            <div className="p-5 border-b border-gray-200 dark:border-gray-800 flex items-start justify-between gap-4 bg-gray-50/70 dark:bg-gray-900/40">
              <div className="flex items-start gap-3">
                <div className="w-10 h-10 rounded-xl bg-indigo-50 dark:bg-indigo-950/60 border border-indigo-200 dark:border-indigo-900/60 flex items-center justify-center text-indigo-600 dark:text-indigo-400 shrink-0">
                  <Layers className="w-5 h-5" />
                </div>
                <div>
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-lg font-bold font-mono text-gray-900 dark:text-white">
                      {selectedPackageForDrawer}
                    </span>
                    <span className="text-[11px] font-semibold px-2 py-0.5 rounded-full bg-indigo-50 dark:bg-indigo-950/60 text-indigo-700 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800">
                      Occurrence Details
                    </span>
                  </div>
                  <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                    Cross-application usage distribution across all software inventories and scans
                  </p>
                </div>
              </div>

              <button
                type="button"
                onClick={() => setSelectedPackageForDrawer(null)}
                className="p-1.5 rounded-lg text-gray-400 hover:text-gray-600 dark:hover:text-gray-200 hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors cursor-pointer"
                title="Close"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Summary Metrics */}
            <div className="p-4 border-b border-gray-200 dark:border-gray-800 grid grid-cols-3 gap-3 bg-white dark:bg-[#111827]">
              <div className="p-3 rounded-xl bg-gray-50 dark:bg-gray-800/50 border border-gray-100 dark:border-gray-800">
                <span className="text-[10px] font-bold uppercase tracking-wider text-gray-400 block mb-0.5">
                  Total Instances
                </span>
                <span className="text-xl font-bold font-mono text-indigo-600 dark:text-indigo-400">
                  {loadingDrawer ? '...' : (drawerData?.occurrence_count ?? 0)}
                </span>
              </div>
              <div className="p-3 rounded-xl bg-gray-50 dark:bg-gray-800/50 border border-gray-100 dark:border-gray-800">
                <span className="text-[10px] font-bold uppercase tracking-wider text-gray-400 block mb-0.5">
                  Applications
                </span>
                <span className="text-xl font-bold font-mono text-gray-900 dark:text-white">
                  {loadingDrawer ? '...' : (drawerData?.applications_count ?? 0)}
                </span>
              </div>
              <div className="p-3 rounded-xl bg-gray-50 dark:bg-gray-800/50 border border-gray-100 dark:border-gray-800">
                <span className="text-[10px] font-bold uppercase tracking-wider text-gray-400 block mb-0.5">
                  Modules
                </span>
                <span className="text-xl font-bold font-mono text-gray-900 dark:text-white">
                  {loadingDrawer ? '...' : (drawerData?.modules_count ?? 0)}
                </span>
              </div>
            </div>

            {/* Filter Toolbar */}
            <div className="p-3 border-b border-gray-100 dark:border-gray-800 bg-gray-50/40 dark:bg-gray-900/20 flex items-center justify-between gap-3">
              <div className="relative flex-1">
                <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-gray-400" />
                <input
                  type="text"
                  value={drawerFilter}
                  onChange={(e) => setDrawerFilter(e.target.value)}
                  placeholder="Filter by application, module, version, manifest path..."
                  className="w-full text-xs pl-9 pr-3 py-1.5 rounded-lg border border-gray-200 dark:border-gray-700 bg-white dark:bg-gray-800 text-gray-900 dark:text-white placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                />
              </div>
              <span className="text-xs text-gray-500 whitespace-nowrap">
                {filteredUsages.length} of {drawerData?.usages?.length ?? 0} usages
              </span>
            </div>

            {/* Drawer Table Scroll Area */}
            <div className="flex-1 overflow-y-auto p-4 space-y-4">
              {loadingDrawer ? (
                <div className="py-16 text-center text-gray-500 space-y-3">
                  <div className="w-8 h-8 border-2 border-indigo-600 border-t-transparent rounded-full animate-spin mx-auto" />
                  <p className="text-xs font-medium">Querying package occurrences across inventories...</p>
                </div>
              ) : filteredUsages.length === 0 ? (
                <div className="py-16 text-center text-gray-400 space-y-2">
                  <p className="text-sm font-semibold">No occurrence records found</p>
                  <p className="text-xs text-gray-500">
                    No matching application modules found for the filter or this package.
                  </p>
                </div>
              ) : (
                <div className="border border-gray-200 dark:border-gray-800 rounded-xl overflow-hidden shadow-2xs">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-gray-50 dark:bg-gray-800 text-[10px] font-bold text-gray-400 uppercase tracking-wider border-b border-gray-200 dark:border-gray-700">
                      <tr>
                        <th className="p-3">Application</th>
                        <th className="p-3">Module</th>
                        <th className="p-3">Version</th>
                        <th className="p-3">Scope / Type</th>
                        <th className="p-3">Manifest Location</th>
                        <th className="p-3">Detection</th>
                        <th className="p-3">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-gray-100 dark:divide-gray-800">
                      {filteredUsages.map((u, i) => (
                        <tr key={`${u.application_id}-${u.module_id}-${i}`} className="hover:bg-gray-50/50 dark:hover:bg-gray-800/40">
                          <td className="p-3">
                            <span className="font-semibold text-gray-900 dark:text-white block">
                              {u.application_name || u.application_id || 'Unknown'}
                            </span>
                            {u.branch && (
                              <span className="text-[10px] text-gray-400 flex items-center gap-1 mt-0.5">
                                <GitBranch className="w-3 h-3" /> {u.branch}
                              </span>
                            )}
                          </td>
                          <td className="p-3 font-mono text-gray-700 dark:text-gray-300">
                            {u.module_name || u.module_id || '-'}
                          </td>
                          <td className="p-3 font-mono font-semibold text-indigo-600 dark:text-indigo-400">
                            {u.version || '-'}
                          </td>
                          <td className="p-3">
                            <div className="flex flex-col gap-1 items-start">
                              <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300 border border-blue-200 dark:border-blue-900">
                                {u.direct_dependency ? 'Direct' : 'Transitive'}
                              </span>
                              <span className="text-[10px] text-gray-500 uppercase font-mono">
                                {u.scope || 'runtime'}
                              </span>
                            </div>
                          </td>
                          <td className="p-3 font-mono text-gray-600 dark:text-gray-400 text-[11px]">
                            <div className="flex items-center gap-1.5" title={u.package_location || 'manifest'}>
                              <FileCode className="w-3.5 h-3.5 text-gray-400 shrink-0" />
                              <span className="truncate max-w-[140px]">{u.package_location || 'manifest'}</span>
                            </div>
                          </td>
                          <td className="p-3 font-mono text-[10px] text-gray-500 uppercase">
                            {u.detection_method || 'cyclonedx'}
                          </td>
                          <td className="p-3">
                            <span className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold ${u.status?.toLowerCase() === 'removed'
                              ? 'bg-rose-50 text-rose-700 dark:bg-rose-950/60 dark:text-rose-300 border border-rose-200 dark:border-rose-900'
                              : 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-900'
                              }`}>
                              {u.status || 'Active'}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {/* Drawer Footer */}
            <div className="p-4 border-t border-gray-200 dark:border-gray-800 bg-gray-50/70 dark:bg-gray-900/40 flex items-center justify-between">
              <span className="text-xs text-gray-500">
                Package Occurrence Tracking &bull; Cross-application dependency inventory
              </span>
              <button
                type="button"
                onClick={() => setSelectedPackageForDrawer(null)}
                className="px-4 py-2 text-xs font-semibold rounded-lg bg-gray-200 dark:bg-gray-700 hover:bg-gray-300 dark:hover:bg-gray-600 text-gray-800 dark:text-gray-200 transition-colors cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default Vulnerabilities;
