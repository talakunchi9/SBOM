import React, { Suspense, lazy } from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { ThemeProvider } from './context/ThemeContext';
import { AppStateProvider } from './context/AppStateContext';
import { Layout } from './components/layout/Layout';

const Dashboard = lazy(() => import('./pages/dashboard').then((m) => ({ default: m.Dashboard })));
const SecurityScans = lazy(() => import('./pages/scans').then((m) => ({ default: m.SecurityScans })));
const SoftwareInventory = lazy(() => import('./pages/inventory').then((m) => ({ default: m.SoftwareInventory })));
const AddInventoryComponent = lazy(() => import('./pages/inventory').then((m) => ({ default: m.AddInventoryComponent })));
const SBOMArtifacts = lazy(() => import('./pages/inventory').then((m) => ({ default: m.SBOMArtifacts })));
const ApplicationsModules = lazy(() => import('./pages/applications').then((m) => ({ default: m.ApplicationsModules })));
const Vulnerabilities = lazy(() => import('./pages/vulnerabilities').then((m) => ({ default: m.Vulnerabilities })));
const Remediation = lazy(() => import('./pages/vulnerabilities').then((m) => ({ default: m.Remediation })));
const VulnerabilityDetail = lazy(() => import('./pages/vulnerabilities').then((m) => ({ default: m.VulnerabilityDetail })));
const Compliance = lazy(() => import('./pages/compliance').then((m) => ({ default: m.Compliance })));
const Policies = lazy(() => import('./pages/compliance').then((m) => ({ default: m.Policies })));
const ExportCenter = lazy(() => import('./pages/export').then((m) => ({ default: m.ExportCenter })));
const SupplyChain = lazy(() => import('./pages/supply-chain').then((m) => ({ default: m.SupplyChain })));
const Monitoring = lazy(() => import('./pages/monitoring').then((m) => ({ default: m.Monitoring })));
const Integrations = lazy(() => import('./pages/monitoring').then((m) => ({ default: m.Integrations })));
const Profile = lazy(() => import('./pages/settings').then((m) => ({ default: m.Profile })));
const Users = lazy(() => import('./pages/settings').then((m) => ({ default: m.Users })));
const Settings = lazy(() => import('./pages/settings').then((m) => ({ default: m.Settings })));
const NotFound = lazy(() => import('./pages/common/NotFound').then((m) => ({ default: m.NotFound })));

const RouteFallback: React.FC = () => (
  <div className="flex flex-col items-center justify-center min-h-[45vh] gap-3">
    <div className="relative flex items-center justify-center w-10 h-10">
      <div className="absolute inset-0 rounded-full border-2 border-blue-200 dark:border-blue-900/60" />
      <div className="w-10 h-10 rounded-full border-2 border-transparent border-t-blue-600 dark:border-t-blue-400 animate-spin" />
    </div>
    <span className="text-xs font-semibold tracking-wide text-gray-500 dark:text-gray-400 animate-pulse">
      Loading view...
    </span>
  </div>
);

export const App: React.FC = () => {
  return (
    <ThemeProvider>
      <AppStateProvider>
        <BrowserRouter>
          <Layout>
            <Suspense fallback={<RouteFallback />}>
              <Routes>
                <Route path="/" element={<Navigate to="/dashboard" replace />} />
                <Route path="/dashboard" element={<Dashboard />} />
                <Route path="/security-scans" element={<SecurityScans />} />
                <Route path="/security-scans/:tab" element={<SecurityScans />} />

                <Route path="/software-inventory" element={<SoftwareInventory />} />
                <Route path="/software-inventory/components" element={<SoftwareInventory />} />
                <Route path="/software-inventory/add" element={<AddInventoryComponent />} />
                <Route path="/software-inventory/applications" element={<ApplicationsModules />} />
                <Route path="/software-inventory/projects" element={<Navigate to="/software-inventory/applications" replace />} />
                <Route path="/software-inventory/artifacts" element={<SBOMArtifacts />} />

                <Route path="/vulnerabilities" element={<Vulnerabilities />} />
                <Route path="/vulnerabilities/:cveId" element={<VulnerabilityDetail />} />
                <Route path="/remediation" element={<Remediation />} />
                <Route path="/compliance" element={<Compliance />} />
                <Route path="/export-center" element={<ExportCenter />} />
                <Route path="/policies" element={<Policies />} />
                <Route path="/supply-chain" element={<SupplyChain />} />
                <Route path="/monitoring" element={<Monitoring />} />
                <Route path="/integrations" element={<Integrations />} />
                <Route path="/profile" element={<Profile />} />
                <Route path="/users" element={<Users />} />
                <Route path="/settings" element={<Settings />} />

                <Route path="*" element={<NotFound />} />
              </Routes>
            </Suspense>
          </Layout>
        </BrowserRouter>
      </AppStateProvider>
    </ThemeProvider>
  );
};

export default App;
