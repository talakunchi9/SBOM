import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  Folder,
  Layers,
  ChevronDown,
  ChevronRight,
  Search,
  Globe,
  Check,
  History,
  X,
} from 'lucide-react';
import type { Project, SBOMComponent, ScanJob, Vulnerability } from '../../types';
import { useAppState } from '../../context/AppStateContext';
import { ScanHistoryModal } from './ScanHistoryModal';

export interface ScopeValue {
  project: string; // 'all' or application name
  app: string;     // 'all' or module name
  scan: string;    // 'all' or scan ID
}

interface ScopeSelectorProps {
  value: ScopeValue;
  onChange: (next: ScopeValue) => void;
  projects?: Project[];
  vulnerabilities?: Vulnerability[];
  scansHistory?: ScanJob[];
  components?: SBOMComponent[];
  loadingScan?: boolean;
  className?: string;
}

export const ScopeSelector: React.FC<ScopeSelectorProps> = ({
  value,
  onChange,
  projects = [],
  vulnerabilities = [],
  scansHistory = [],
  components = [],
  loadingScan = false,
  className = '',
}) => {
  const { showDecommissioned } = useAppState();

  const [isOpen, setIsOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedApps, setExpandedApps] = useState<Record<string, boolean>>({});
  const [historyModalOpen, setHistoryModalOpen] = useState(false);
  const [historyTarget, setHistoryTarget] = useState<{ app: string; module: string }>({
    app: '',
    module: '',
  });

  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const dropdownRef = useRef<HTMLDivElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const [menuPos, setMenuPos] = useState<{ top: number; left: number; width: number; maxHeight: number } | null>(null);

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

  const updateMenuPosition = () => {
    if (!triggerRef.current) return;
    const rect = triggerRef.current.getBoundingClientRect();
    const padding = 12;
    const gap = 8;
    const width = Math.min(384, window.innerWidth - padding * 2);
    const left = Math.max(padding, Math.min(rect.left, window.innerWidth - width - padding));
    const spaceBelow = window.innerHeight - rect.bottom - padding - gap;
    const spaceAbove = rect.top - padding - gap;
    const openUp = spaceBelow < 240 && spaceAbove > spaceBelow;
    const maxHeight = Math.max(200, Math.min(480, openUp ? spaceAbove : spaceBelow));
    const top = openUp ? Math.max(padding, rect.top - gap - maxHeight) : rect.bottom + gap;
    setMenuPos({ top, left, width, maxHeight });
  };

  // Close dropdown on outside click or Escape key, and keep position inside viewport
  useEffect(() => {
    const handleOutsideClick = (e: MouseEvent) => {
      const target = e.target as Node;
      if (
        rootRef.current &&
        !rootRef.current.contains(target) &&
        (!dropdownRef.current || !dropdownRef.current.contains(target))
      ) {
        setIsOpen(false);
      }
    };

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setIsOpen(false);
      }
    };

    if (isOpen) {
      updateMenuPosition();
      window.addEventListener('resize', updateMenuPosition);
      window.addEventListener('scroll', updateMenuPosition, true);
      document.addEventListener('mousedown', handleOutsideClick);
      document.addEventListener('keydown', handleKeyDown);
      setTimeout(() => searchInputRef.current?.focus(), 50);
    }

    return () => {
      window.removeEventListener('resize', updateMenuPosition);
      window.removeEventListener('scroll', updateMenuPosition, true);
      document.removeEventListener('mousedown', handleOutsideClick);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen]);

  // Derive unique applications and their modules
  const applicationTree = useMemo(() => {
    const appSet = new Set<string>();
    (projects || []).forEach((p) => {
      const pStatus = (p.lifecycleStatus || (p as any).lifecycle_status || '').toLowerCase().trim();
      if (!showDecommissioned && (pStatus === 'decommissioned' || pStatus === 'inactive')) return;
      if (p.name) appSet.add(p.name);
    });
    (vulnerabilities || []).forEach((v) => {
      if (!showDecommissioned && decommAppNames.has((v.project || '').toLowerCase().trim())) return;
      if (v.project) appSet.add(v.project);
    });
    (scansHistory || []).forEach((s) => {
      if (s.isBulkAggregate) return;
      const sStatus = (s.lifecycleStatus || (s as any).lifecycle_status || '').toLowerCase().trim();
      if (!showDecommissioned && (sStatus === 'decommissioned' || sStatus === 'inactive' || decommAppNames.has((s.targetProject || '').toLowerCase().trim()))) return;
      if (s.targetProject) appSet.add(s.targetProject);
    });
    (components || []).forEach((c) => {
      const appName = (c.application || c.project || '').trim();
      if (!appName) return;
      if (!showDecommissioned && decommAppNames.has(appName.toLowerCase())) return;
      appSet.add(appName);
    });

    const apps = Array.from(appSet).sort((a, b) => a.localeCompare(b));

    return apps.map((appName) => {
      const appKey = appName.toLowerCase().trim();

      // Total vulns for this application across all modules
      const appVulns = (vulnerabilities || []).filter(
        (v) => (v.project || '').toLowerCase().trim() === appKey
      );

      // Collect unique modules for this application
      const moduleMap = new Map<string, { name: string; vulnCount: number; lastScan?: ScanJob }>();

      (scansHistory || []).forEach((scan) => {
        if (
          !scan.isBulkAggregate &&
          (scan.targetProject || '').toLowerCase().trim() === appKey &&
          scan.appService
        ) {
          const modKey = scan.appService.toLowerCase().trim();
          if (!moduleMap.has(modKey)) {
            const modVulns = (vulnerabilities || []).filter(
              (v) =>
                (v.project || '').toLowerCase().trim() === appKey &&
                (v.application || '').toLowerCase().trim() === modKey
            );
            moduleMap.set(modKey, {
              name: scan.appService,
              vulnCount: modVulns.length,
              lastScan: scan,
            });
          }
        }
      });

      (vulnerabilities || []).forEach((v) => {
        if (
          (v.project || '').toLowerCase().trim() === appKey &&
          v.application &&
          v.application.toLowerCase().trim() !== appKey
        ) {
          const modKey = v.application.toLowerCase().trim();
          if (!moduleMap.has(modKey)) {
            const modVulns = (vulnerabilities || []).filter(
              (item) =>
                (item.project || '').toLowerCase().trim() === appKey &&
                (item.application || '').toLowerCase().trim() === modKey
            );
            moduleMap.set(modKey, {
              name: v.application,
              vulnCount: modVulns.length,
            });
          }
        }
      });

      (components || []).forEach((c) => {
        const compApp = (c.application || c.project || '').toLowerCase().trim();
        const compMod = (c.module || c.projectApplication || '').trim();
        if (compApp === appKey && compMod) {
          const modKey = compMod.toLowerCase();
          if (!moduleMap.has(modKey)) {
            const modVulns = (vulnerabilities || []).filter(
              (item) =>
                (item.project || '').toLowerCase().trim() === appKey &&
                (item.application || '').toLowerCase().trim() === modKey
            );
            moduleMap.set(modKey, {
              name: compMod,
              vulnCount: modVulns.length,
            });
          }
        }
      });

      const modules = Array.from(moduleMap.values()).sort((a, b) => a.name.localeCompare(b.name));

      return {
        name: appName,
        isDecommissioned: decommAppNames.has(appKey),
        vulnCount: appVulns.length,
        modules,
      };
    });
  }, [projects, vulnerabilities, scansHistory, components, showDecommissioned, decommAppNames]);

  // Compute selected scope display label
  const selectedLabel = useMemo(() => {
    if (value.project === 'all') {
      return 'All Applications & Modules';
    }

    if (value.scan && value.scan !== 'all') {
      const matchedScan = (scansHistory || []).find((s) => s.id === value.scan);
      const version = matchedScan?.releaseTag || value.scan.slice(0, 8);
      const mod = value.app !== 'all' ? value.app : (matchedScan?.appService || 'Main');
      return `${value.project} / ${mod} / ${version}`;
    }

    if (value.app && value.app !== 'all') {
      return `${value.project} / ${value.app}`;
    }

    return value.project;
  }, [value, scansHistory]);

  // Expand / collapse application
  const toggleExpand = (appName: string) => {
    setExpandedApps((prev) => ({
      ...prev,
      [appName]: !prev[appName],
    }));
  };

  // Scope selection handler
  const handleSelect = (scope: ScopeValue) => {
    onChange(scope);
    setIsOpen(false);
  };

  // Open scan history modal
  const openHistory = (appName: string, modName: string) => {
    setHistoryTarget({ app: appName, module: modName });
    setHistoryModalOpen(true);
  };

  // Filtered applications and modules based on search query
  const searchResults = useMemo(() => {
    if (!searchQuery.trim()) {
      return {
        isSearch: false,
        apps: applicationTree,
        matchedModules: [],
      };
    }

    const q = searchQuery.toLowerCase().trim();

    // 1. Applications matching query
    const matchingApps = applicationTree.filter(
      (app) => app.name.toLowerCase().includes(q) || app.modules.some((m) => m.name.toLowerCase().includes(q))
    );

    // 2. Direct module matches with parent application name
    const directModules: Array<{ appName: string; moduleName: string; vulnCount: number }> = [];
    applicationTree.forEach((app) => {
      app.modules.forEach((mod) => {
        if (mod.name.toLowerCase().includes(q) || `${app.name} / ${mod.name}`.toLowerCase().includes(q)) {
          directModules.push({
            appName: app.name,
            moduleName: mod.name,
            vulnCount: mod.vulnCount,
          });
        }
      });
    });

    return {
      isSearch: true,
      apps: matchingApps,
      matchedModules: directModules,
    };
  }, [applicationTree, searchQuery]);

  const isCurrentSelection = (p: string, a: string, s: string) => {
    return value.project === p && value.app === a && value.scan === s;
  };

  // Has selected a specific module or application
  const canShowHistoryControl = value.project !== 'all';

  return (
    <>
      <div className={`relative flex items-center gap-1.5 sm:gap-2 flex-wrap sm:flex-nowrap ${className}`} ref={rootRef}>
        {/* Main Scope Selector Trigger */}
        <button
          ref={triggerRef}
          type="button"
          onClick={() => {
            if (!isOpen) updateMenuPosition();
            setIsOpen((prev) => !prev);
          }}
          className={`flex items-center gap-2 px-2.5 sm:px-3 py-1.5 text-xs font-semibold rounded-xl border transition-all cursor-pointer shadow-2xs max-w-full ${
            isOpen
              ? 'bg-blue-50/80 dark:bg-blue-950/50 border-blue-400 dark:border-blue-700 text-blue-900 dark:text-blue-100 ring-2 ring-blue-500/20'
              : value.project !== 'all'
              ? 'bg-white dark:bg-gray-800 border-blue-300 dark:border-blue-800 text-blue-900 dark:text-blue-200 hover:border-blue-400'
              : 'bg-white dark:bg-gray-800 border-gray-200 dark:border-gray-700 text-gray-800 dark:text-gray-200 hover:border-gray-300 dark:hover:border-gray-600'
          }`}
          aria-expanded={isOpen}
          aria-haspopup="listbox"
          title="Select Application, Module, or Scope"
        >
          {value.app !== 'all' ? (
            <Layers className="w-4 h-4 text-blue-500 shrink-0" />
          ) : (
            <Folder className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0" />
          )}
          <span className="max-w-[140px] xs:max-w-[200px] sm:max-w-[280px] md:max-w-[320px] truncate text-left">
            {selectedLabel}
          </span>
          <ChevronDown
            className={`w-3.5 h-3.5 text-gray-400 shrink-0 transition-transform duration-200 ${
              isOpen ? 'rotate-180' : ''
            }`}
          />
        </button>

        {/* Loading Scan Indicator */}
        {loadingScan && (
          <span className="text-[11px] text-blue-600 dark:text-blue-400 font-medium animate-pulse shrink-0">
            Loading scan…
          </span>
        )}

        {/* Hierarchical Dropdown Menu (Viewport-clamped portal) */}
        {isOpen && menuPos && createPortal(
          <div
            ref={dropdownRef}
            style={{
              position: 'fixed',
              top: menuPos.top,
              left: menuPos.left,
              width: menuPos.width,
              maxHeight: menuPos.maxHeight,
            }}
            className="bg-white dark:bg-[#111827] border border-gray-200 dark:border-gray-800 rounded-2xl shadow-xl z-50 overflow-hidden animate-fadeIn flex flex-col"
          >
            {/* Search Input Bar */}
            <div className="p-2.5 border-b border-gray-100 dark:border-gray-800 bg-gray-50/70 dark:bg-gray-900/40 shrink-0">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-gray-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  ref={searchInputRef}
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search application or module..."
                  className="w-full text-xs pl-8 pr-7 py-1.5 rounded-lg border border-gray-200 dark:border-gray-700 bg-white dark:bg-gray-800 text-gray-900 dark:text-white placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500 transition-all"
                />
                {searchQuery && (
                  <button
                    type="button"
                    onClick={() => setSearchQuery('')}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-gray-400 hover:text-gray-600 dark:hover:text-gray-300 cursor-pointer"
                  >
                    <X className="w-3 h-3" />
                  </button>
                )}
              </div>
            </div>

            {/* Scrollable Content */}
            <div className="flex-1 overflow-y-auto p-1.5 space-y-1.5 divide-y divide-gray-100 dark:divide-gray-800/60">
              {/* Group A: Organization Scope */}
              {!searchResults.isSearch && (
                <div className="pt-0.5 pb-1">
                  <button
                    type="button"
                    onClick={() => handleSelect({ project: 'all', app: 'all', scan: 'all' })}
                    className={`w-full flex items-center justify-between px-2.5 py-2 rounded-xl text-xs transition-all cursor-pointer text-left ${
                      isCurrentSelection('all', 'all', 'all')
                        ? 'bg-blue-50 dark:bg-blue-950/60 text-blue-900 dark:text-blue-200 font-bold border border-blue-200 dark:border-blue-800'
                        : 'text-gray-800 dark:text-gray-200 hover:bg-gray-50 dark:hover:bg-gray-800/80'
                    }`}
                  >
                    <div className="flex items-center gap-2.5">
                      <div className="w-7 h-7 rounded-lg bg-blue-100/60 dark:bg-blue-900/40 flex items-center justify-center text-blue-600 dark:text-blue-400">
                        <Globe className="w-4 h-4" />
                      </div>
                      <div>
                        <div className="font-bold text-xs">All Applications & Modules</div>
                        <div className="text-[10px] text-gray-400 font-normal">
                          Organization-wide aggregated scope
                        </div>
                      </div>
                    </div>
                    {isCurrentSelection('all', 'all', 'all') && (
                      <Check className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0 ml-2" />
                    )}
                  </button>
                </div>
              )}

              {/* Search Results Display */}
              {searchResults.isSearch ? (
                <div className="pt-1.5 space-y-1">
                  <div className="px-2.5 py-1 text-[10px] font-bold text-gray-400 dark:text-gray-500 uppercase tracking-wider">
                    Search Results ({searchResults.matchedModules.length + searchResults.apps.length})
                  </div>

                  {searchResults.apps.length === 0 && searchResults.matchedModules.length === 0 ? (
                    <div className="py-8 text-center text-xs text-gray-400 dark:text-gray-500">
                      No applications or modules match "{searchQuery}"
                    </div>
                  ) : (
                    <>
                      {/* Matching Applications */}
                      {searchResults.apps.map((app) => (
                        <div key={`s-app-${app.name}`} className="space-y-0.5">
                          <button
                            type="button"
                            onClick={() => handleSelect({ project: app.name, app: 'all', scan: 'all' })}
                            className="w-full flex items-center justify-between px-2.5 py-1.5 rounded-lg text-xs hover:bg-blue-50/50 dark:hover:bg-gray-800 text-left transition-colors cursor-pointer"
                          >
                            <span className="flex items-center gap-2 font-semibold text-gray-800 dark:text-gray-200 truncate">
                              <Folder className="w-3.5 h-3.5 text-blue-600 shrink-0" />
                              <span className="truncate">{app.name}</span>
                              <span className="text-[10px] text-gray-400 font-normal">
                                (All Modules)
                              </span>
                            </span>
                            <span className="text-[10px] px-1.5 py-0.5 rounded bg-gray-100 dark:bg-gray-800 text-gray-500 font-mono">
                              {app.vulnCount} vulns
                            </span>
                          </button>
                        </div>
                      ))}

                      {/* Matching Modules with Explicit Parent Application */}
                      {searchResults.matchedModules.map((item) => (
                        <div
                          key={`s-mod-${item.appName}-${item.moduleName}`}
                          className="flex items-center justify-between px-2.5 py-1.5 rounded-lg text-xs hover:bg-blue-50/50 dark:hover:bg-gray-800 transition-colors group"
                        >
                          <button
                            type="button"
                            onClick={() =>
                              handleSelect({ project: item.appName, app: item.moduleName, scan: 'all' })
                            }
                            className="flex items-center gap-2 text-left truncate flex-1 cursor-pointer"
                          >
                            <Layers className="w-3.5 h-3.5 text-blue-500 shrink-0" />
                            <span className="truncate">
                              <strong className="text-gray-900 dark:text-white font-semibold">
                                {item.appName}
                              </strong>
                              <span className="text-gray-400 mx-1">/</span>
                              <span className="text-blue-600 dark:text-blue-400 font-medium">
                                {item.moduleName}
                              </span>
                            </span>
                          </button>

                          <div className="flex items-center gap-1.5 shrink-0 ml-2">
                            <span className="text-[10px] px-1.5 py-0.5 rounded bg-gray-100 dark:bg-gray-800 text-gray-500 font-mono">
                              {item.vulnCount} vulns
                            </span>
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                openHistory(item.appName, item.moduleName);
                              }}
                              className="p-1 rounded text-gray-400 hover:text-blue-600 dark:hover:text-blue-400 hover:bg-gray-200 dark:hover:bg-gray-700 transition-colors cursor-pointer"
                              title={`Scan history for ${item.appName} / ${item.moduleName}`}
                            >
                              <History className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </div>
                      ))}
                    </>
                  )}
                </div>
              ) : (
                /* Normal Hierarchical Application Tree */
                <div className="pt-1.5 space-y-1">
                  <div className="px-2.5 py-1 text-[10px] font-bold text-gray-400 dark:text-gray-500 uppercase tracking-wider flex items-center justify-between">
                    <span>Applications ({applicationTree.length})</span>
                    <span className="text-[9px] text-gray-400 font-normal">Click arrow to expand</span>
                  </div>

                  {applicationTree.length === 0 ? (
                    <div className="py-6 text-center text-xs text-gray-400">
                      No applications found.
                    </div>
                  ) : (
                    applicationTree.map((app) => {
                      const isExpanded = Boolean(expandedApps[app.name]);
                      const isAppSelected =
                        value.project === app.name && value.app === 'all' && value.scan === 'all';

                      return (
                        <div key={app.name} className="space-y-0.5 rounded-xl transition-colors">
                          {/* Application Row */}
                          <div
                            className={`flex items-center justify-between px-1.5 py-1.5 rounded-lg text-xs transition-colors ${
                              isAppSelected
                                ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-900 dark:text-blue-200 font-bold'
                                : 'hover:bg-gray-50 dark:hover:bg-gray-800 text-gray-800 dark:text-gray-200'
                            }`}
                          >
                            <div className="flex items-center gap-1.5 min-w-0 flex-1">
                              {/* Expand/Collapse Chevron (Does NOT trigger selection) */}
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  toggleExpand(app.name);
                                }}
                                className="p-1 rounded hover:bg-gray-200 dark:hover:bg-gray-700 text-gray-400 hover:text-gray-600 dark:hover:text-gray-300 transition-colors cursor-pointer"
                                aria-label={isExpanded ? 'Collapse modules' : 'Expand modules'}
                              >
                                {isExpanded ? (
                                  <ChevronDown className="w-3.5 h-3.5" />
                                ) : (
                                  <ChevronRight className="w-3.5 h-3.5" />
                                )}
                              </button>

                              {/* Application Name Click -> Selects Application Scope */}
                              <button
                                type="button"
                                onClick={() =>
                                  handleSelect({ project: app.name, app: 'all', scan: 'all' })
                                }
                                className="flex items-center gap-2 truncate text-left flex-1 cursor-pointer"
                              >
                                <Folder className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400 shrink-0" />
                                <span className="truncate">{app.name}</span>
                                {app.isDecommissioned && (
                                  <span className="text-[9px] font-bold px-1.5 py-0.5 rounded bg-rose-100 text-rose-700 dark:bg-rose-950/60 dark:text-rose-300 border border-rose-300 dark:border-rose-800">
                                    Decommissioned
                                  </span>
                                )}
                              </button>
                            </div>

                            <div className="flex items-center gap-2 shrink-0 ml-2">
                              <span className="text-[10px] px-1.5 py-0.5 rounded bg-gray-100 dark:bg-gray-800 text-gray-500 font-mono">
                                {app.vulnCount} vulns
                              </span>
                              {isAppSelected && (
                                <Check className="w-3.5 h-3.5 text-blue-600 shrink-0" />
                              )}
                            </div>
                          </div>

                          {/* Expanded Modules Sub-tree */}
                          {isExpanded && (
                            <div className="pl-6 pr-1 py-1 space-y-0.5 border-l-2 border-blue-200 dark:border-blue-900/60 ml-3 my-0.5">
                              {/* Option: All Modules for this Application */}
                              <button
                                type="button"
                                onClick={() =>
                                  handleSelect({ project: app.name, app: 'all', scan: 'all' })
                                }
                                className={`w-full flex items-center justify-between px-2 py-1 rounded-md text-[11px] transition-colors cursor-pointer text-left ${
                                  isAppSelected
                                    ? 'bg-blue-100/60 dark:bg-blue-900/40 text-blue-800 dark:text-blue-300 font-semibold'
                                    : 'text-gray-600 dark:text-gray-400 hover:bg-gray-100 dark:hover:bg-gray-800'
                                }`}
                              >
                                <span>All Modules Combined</span>
                                <span className="text-[10px] text-gray-400">{app.vulnCount} vulns</span>
                              </button>

                              {/* Individual Modules */}
                              {app.modules.length === 0 ? (
                                <div className="text-[11px] text-gray-400 py-1 pl-2 italic">
                                  No distinct modules found.
                                </div>
                              ) : (
                                app.modules.map((mod) => {
                                  const isModSelected =
                                    value.project === app.name &&
                                    value.app === mod.name &&
                                    value.scan === 'all';

                                  return (
                                    <div
                                      key={`${app.name}-${mod.name}`}
                                      className={`flex items-center justify-between px-2 py-1 rounded-md text-[11px] transition-colors group ${
                                        isModSelected
                                          ? 'bg-blue-100/60 dark:bg-blue-900/40 text-blue-800 dark:text-blue-300 font-semibold'
                                          : 'text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-800'
                                      }`}
                                    >
                                      {/* Module Name Click -> Selects Latest Scan Scope for Module */}
                                      <button
                                        type="button"
                                        onClick={() =>
                                          handleSelect({
                                            project: app.name,
                                            app: mod.name,
                                            scan: 'all',
                                          })
                                        }
                                        className="flex items-center gap-2 text-left truncate flex-1 cursor-pointer"
                                      >
                                        <Layers className="w-3 h-3 text-blue-500 shrink-0" />
                                        <span className="truncate">{mod.name}</span>
                                      </button>

                                      <div className="flex items-center gap-1.5 shrink-0 ml-2">
                                        <span className="text-[10px] text-gray-400 font-mono">
                                          {mod.vulnCount} vulns
                                        </span>

                                        {/* Separate Scan History Trigger */}
                                        <button
                                          type="button"
                                          onClick={(e) => {
                                            e.stopPropagation();
                                            openHistory(app.name, mod.name);
                                          }}
                                          className="p-1 rounded text-gray-400 hover:text-blue-600 dark:hover:text-blue-400 hover:bg-gray-200 dark:hover:bg-gray-700 transition-colors cursor-pointer"
                                          title={`Scan history for ${app.name} / ${mod.name}`}
                                        >
                                          <History className="w-3 h-3" />
                                        </button>

                                        {isModSelected && (
                                          <Check className="w-3.5 h-3.5 text-blue-600 shrink-0" />
                                        )}
                                      </div>
                                    </div>
                                  );
                                })
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })
                  )}
                </div>
              )}
            </div>

            {/* Footer with hint */}
            <div className="px-3 py-2 border-t border-gray-100 dark:border-gray-800 bg-gray-50/70 dark:bg-gray-900/60 flex items-center justify-between text-[11px] text-gray-500 shrink-0">
              <span>Click name to select · arrow to expand</span>
              {value.project !== 'all' && (
                <button
                  type="button"
                  onClick={() => handleSelect({ project: 'all', app: 'all', scan: 'all' })}
                  className="text-blue-600 dark:text-blue-400 hover:underline font-semibold cursor-pointer"
                >
                  Reset to Org
                </button>
              )}
            </div>
          </div>,
          document.body
        )}
      </div>

      {/* Standalone Scan History Modal */}
      <ScanHistoryModal
        isOpen={historyModalOpen}
        onClose={() => setHistoryModalOpen(false)}
        applicationName={historyTarget.app}
        moduleName={historyTarget.module}
        scans={scansHistory}
        currentScanId={value.scan}
        onSelectScan={(scan) => {
          handleSelect({
            project: scan.targetProject || historyTarget.app,
            app: scan.appService || historyTarget.module,
            scan: scan.id,
          });
        }}
      />
    </>
  );
};
