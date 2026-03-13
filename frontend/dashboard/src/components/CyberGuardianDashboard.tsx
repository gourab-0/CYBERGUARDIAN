import { useState, useCallback, useMemo, lazy, Suspense } from "react"
import { useAuth } from "../contexts/AuthContext"
import { useNavigate } from "react-router-dom"
import { DashboardHeader } from "./dashboard/dashboard-header"
import { DashboardSidebar } from "./dashboard/dashboard-sidebar"
import { Lock, AlertTriangle } from "lucide-react"

// Lazy load heavy components for better performance
const DashboardHome = lazy(() => import("./dashboard/dashboard-home").then(module => ({ default: module.DashboardHome })));
const DashboardAbout = lazy(() => import("./dashboard/dashboard-about").then(module => ({ default: module.DashboardAbout })));
const ThreatDetection = lazy(() => import("./dashboard/threat-detection").then(module => ({ default: module.ThreatDetection })));
const PhishingDetector = lazy(() => import("./dashboard/phishing-detector").then(module => ({ default: module.PhishingDetector })));
const VulnerabilityScanner = lazy(() => import("./dashboard/vulnerability-scanner").then(module => ({ default: module.VulnerabilityScanner })));
const FullScan = lazy(() => import("./dashboard/full-scan").then(module => ({ default: module.FullScan })));

// Loading component for dashboard sections
const DashboardLoading = () => (
  <div className="flex items-center justify-center min-h-[400px]" role="status" aria-label="Loading dashboard content">
    <div className="text-center">
      <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-primary mx-auto mb-3"></div>
      <p className="text-sm text-muted-foreground">Loading dashboard content...</p>
    </div>
  </div>
);

export function CyberGuardianDashboard() {
  const { user, loading } = useAuth()
  const navigate = useNavigate()
  const [activeTab, setActiveTab] = useState("home")
  const [showAuthWarning, setShowAuthWarning] = useState(false)
  
  const isAuthenticated = !!user

  // Memoized configuration for better performance
  const { lockedFeatures } = useMemo(() => ({
    lockedFeatures: ["threat-detection", "vulnerability-scanner", "full-scan"]
  }), []);
  
  // Memoized callback for handling locked features
  const handleLockedFeatureClick = useCallback((feature: string) => {
    if (!isAuthenticated && lockedFeatures.includes(feature)) {
      setShowAuthWarning(true)
      setTimeout(() => setShowAuthWarning(false), 3000)
      return false
    }
    return true
  }, [isAuthenticated, lockedFeatures])

  // Memoized content renderer with Suspense wrapping
  const renderActualContent = useCallback(() => {
    const ContentComponent = () => {
      switch (activeTab) {
        case "home":
          return <DashboardHome />
        case "about":
          return <DashboardAbout />
        case "threat-detection":
          return <ThreatDetection />
        case "phishing-detector":
          return <PhishingDetector />
        case "vulnerability-scanner":
          return <VulnerabilityScanner />
        case "full-scan":
          return <FullScan />
        default:
          return <DashboardHome />
      }
    }
    
    return (
      <Suspense fallback={<DashboardLoading />}>
        <div className="critical-above-fold" role="main" aria-live="polite" aria-label={`Dashboard ${activeTab} section`}>
          <ContentComponent />
        </div>
      </Suspense>
    )
  }, [activeTab])

  // Memoized content rendering for better performance
  const renderContent = useCallback(() => {
    const isFeatureLocked = !isAuthenticated && lockedFeatures.includes(activeTab)
    
    if (isFeatureLocked) {
      return (
        <div className="relative w-full" style={{ minHeight: 'calc(100vh - 8rem)' }} role="main" aria-labelledby="locked-feature-title">
          {/* Blurred background content */}
          <div className="filter blur-md opacity-40 select-none pointer-events-none" aria-hidden="true">
            {renderActualContent()}
          </div>
          
          {/* Lock overlay - perfectly centered in the content area */}
          <div className="absolute inset-0 flex flex-col items-center justify-center bg-background/20 backdrop-blur-[2px] z-20">
            <div className="text-center bg-slate-900/95 backdrop-blur-xl rounded-3xl p-10 border border-cyan-500/30 shadow-2xl max-w-lg mx-auto" role="dialog" aria-modal="true" aria-labelledby="locked-feature-title">
              <Lock className="w-14 h-14 text-cyan-400 mx-auto mb-6" aria-hidden="true" />
              <h2 id="locked-feature-title" className="text-2xl font-bold text-white mb-4">Feature Locked</h2>
              <p className="text-gray-400 mb-8 max-w-sm mx-auto">
                Please login or create an account to access our premium security scanning tools.
              </p>
              <div className="flex flex-col sm:flex-row gap-4 justify-center">
                <button
                  onClick={() => navigate('/auth')}
                  className="bg-primary hover:bg-primary/90 text-primary-foreground px-6 py-2.5 rounded-xl font-semibold transition-all shadow-lg hover:shadow-primary/20 flex items-center justify-center gap-2"
                >
                  <span>Login</span>
                </button>
                <button
                  onClick={() => navigate('/auth?signup=true')}
                  className="bg-slate-800 hover:bg-slate-700 text-white px-6 py-2.5 rounded-xl font-semibold border border-slate-600 transition-all flex items-center justify-center gap-2"
                >
                  <span>Sign Up</span>
                </button>
              </div>
              <button
                onClick={() => setActiveTab("home")}
                className="mt-6 text-sm text-gray-500 hover:text-cyan-400 transition-colors"
              >
                Continue in Tour Mode
              </button>
            </div>
          </div>
        </div>
      )
    }
    
    return renderActualContent()
  }, [isAuthenticated, lockedFeatures, activeTab, navigate, renderActualContent])

  // Memoized tab change handler
  const handleTabChange = useCallback((tab: string) => {
    if (handleLockedFeatureClick(tab)) {
      setActiveTab(tab)
    }
  }, [handleLockedFeatureClick])

  // If auth is still loading, show a full-page loading state
  if (loading) {
    return (
      <div className="min-h-screen bg-background flex items-center justify-center">
        <div className="text-center">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-primary mx-auto mb-4"></div>
          <p className="text-lg text-muted-foreground">Initializing CyberGuardian...</p>
        </div>
      </div>
    )
  }

  return (
    <div className="min-h-screen bg-background" role="application" aria-label="CyberGuardian Dashboard">
      {/* Skip navigation for keyboard users */}
      <a href="#main-dashboard-content" className="skip-link">
        Skip to dashboard content
      </a>
      
      <DashboardHeader />
      <div className="flex flex-optimized">
        <DashboardSidebar 
          activeTab={activeTab} 
          onTabChange={handleTabChange}
          isAuthenticated={isAuthenticated}
          lockedFeatures={lockedFeatures}
        />
        <div 
          id="main-dashboard-content"
          className="flex-1 p-6 ml-64 mt-16 focus:outline-none relative" 
          tabIndex={-1}
          role="main"
          aria-label="Dashboard main content"
        >
          {renderContent()}
        </div>
      </div>
      
      {/* Authentication Warning Popup with improved accessibility */}
      {showAuthWarning && (
        <div 
          className="fixed inset-0 bg-black/70 backdrop-blur-sm flex items-center justify-center z-50 animate-in fade-in duration-300" 
          role="dialog" 
          aria-modal="true"
          aria-labelledby="auth-warning-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) {
              setShowAuthWarning(false)
            }
          }}
        >
          <div className="bg-slate-900/95 backdrop-blur-xl rounded-2xl p-8 border border-red-500/50 shadow-2xl max-w-md mx-4 animate-in zoom-in duration-300">
            <div className="text-center">
              <AlertTriangle className="w-12 h-12 text-red-400 mx-auto mb-4" aria-hidden="true" />
              <h2 id="auth-warning-title" className="text-xl font-bold text-white mb-3">Authentication Required</h2>
              <p className="text-accessible-gray mb-6">
                Please login or create an account to access this feature
              </p>
              <div className="flex flex-col gap-4 mb-4">
                <button
                  onClick={() => navigate('/auth')}
                  className="bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-600 hover:to-blue-700 text-white px-8 py-3 rounded-xl font-semibold transition-all duration-300 shadow-lg hover:shadow-cyan-500/40 flex items-center justify-center gap-2 focus-ring-primary"
                  aria-describedby="login-popup-desc"
                >
                  <span>Login</span>
                  <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/><polyline points="10 17 15 12 10 7"/><line x1="15" y1="12" x2="3" y2="12"/></svg>
                </button>
                <p id="login-popup-desc" className="sr-only">Navigate to login page to access premium features</p>
                
                <button
                  onClick={() => navigate('/auth?signup=true')}
                  className="bg-gradient-to-r from-purple-500 to-purple-700 hover:from-purple-600 hover:to-purple-800 text-white px-8 py-3 rounded-xl font-semibold transition-all duration-300 shadow-lg hover:shadow-purple-500/40 flex items-center justify-center gap-2 focus-ring-primary"
                  aria-describedby="signup-popup-desc"
                >
                  <span>Create Account</span>
                  <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/><line x1="20" y1="8" x2="20" y2="14"/><line x1="23" y1="11" x2="17" y2="11"/></svg>
                </button>
                <p id="signup-popup-desc" className="sr-only">Create new account to access all cybersecurity features</p>
              </div>
              <button
                onClick={() => setShowAuthWarning(false)}
                className="text-accessible-gray hover:text-white text-sm transition-colors duration-300 underline focus-ring-primary"
                aria-label="Close authentication warning and continue in tour mode"
              >
                Continue in Tour Mode
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}