import { lazy, Suspense } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Route, Routes, Navigate } from "react-router-dom";
import { Toaster as Sonner } from "@/components/ui/sonner";
import { Toaster } from "@/components/ui/toaster";
import { TooltipProvider } from "@/components/ui/tooltip";
import { AuthProvider } from "@/contexts/AuthContext";
import { LiveDataProvider } from "@/contexts/LiveDataContext";
import ProtectedRoute from "@/components/ProtectedRoute";
import DashboardLayout from "./components/DashboardLayout";

const Login = lazy(() => import("./pages/Login"));
const Dashboard = lazy(() => import("./pages/Dashboard"));
const TrafficAnalysis = lazy(() => import("./pages/TrafficAnalysis"));
const UploadDetect = lazy(() => import("./pages/UploadDetect"));
const ThreatLogs = lazy(() => import("./pages/ThreatLogs"));
const ModelSecurity = lazy(() => import("./pages/ModelSecurity"));
const AdversarialDetection = lazy(() => import("./pages/AdversarialDetection"));
const ModelIntegrity = lazy(() => import("./pages/ModelIntegrity"));
const ModelArena = lazy(() => import("./pages/ModelArena"));
const NotFound = lazy(() => import("./pages/NotFound"));

const queryClient = new QueryClient();

const PageLoader = () => (
  <div className="flex h-screen w-full items-center justify-center bg-background">
    <div className="h-8 w-8 animate-spin rounded-full border-4 border-primary border-t-transparent" />
  </div>
);

const App = () => (
  <QueryClientProvider client={queryClient}>
    <TooltipProvider>
      <Toaster />
      <Sonner />
      <AuthProvider>
        <LiveDataProvider>
        <BrowserRouter>
          <Suspense fallback={<PageLoader />}>
            <Routes>
              <Route path="/login" element={<Login />} />
              <Route path="/" element={<Navigate to="/dashboard" replace />} />
              <Route element={<ProtectedRoute><DashboardLayout /></ProtectedRoute>}>
                <Route path="/dashboard" element={<Dashboard />} />
                <Route path="/traffic-analysis" element={<TrafficAnalysis />} />
                <Route path="/upload-detect" element={<UploadDetect />} />
                <Route path="/threat-logs" element={<ThreatLogs />} />
                <Route path="/model-security" element={<ModelSecurity />} />
                <Route path="/adversarial-detection" element={<AdversarialDetection />} />
                <Route path="/model-integrity" element={<ModelIntegrity />} />
                <Route path="/model-arena" element={<ModelArena />} />
              </Route>
              <Route path="*" element={<NotFound />} />
            </Routes>
          </Suspense>
        </BrowserRouter>
        </LiveDataProvider>
      </AuthProvider>
    </TooltipProvider>
  </QueryClientProvider>
);

export default App;
