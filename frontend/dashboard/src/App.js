import React, { Suspense, lazy, ErrorBoundary } from 'react';
import { BrowserRouter as Router, Routes, Route } from 'react-router-dom';
import { AuthProvider } from './contexts/AuthContext';
import ProtectedRoute from './components/ProtectedRoute';

// Code splitting with React.lazy for better performance
const LandingPage = lazy(() => import('./pages/LandingPage'));
const CyberAuthPage = lazy(() => import('./pages/CyberAuthPage'));
const DashboardPage = lazy(() => import('./pages/DashboardPage'));
const LocalDatabaseDebugger = lazy(() => import('./components/LocalDatabaseDebugger'));

// Loading component for Suspense fallbacks
const LoadingSpinner = () => (
  <div className="min-h-screen bg-background flex items-center justify-center" role="status" aria-label="Loading">
    <div className="text-center">
      <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-primary mx-auto mb-4"></div>
      <p className="text-muted-foreground">Loading...</p>
    </div>
  </div>
);

// Error Boundary component
class AppErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false };
  }

  static getDerivedStateFromError(error) {
    return { hasError: true };
  }

  componentDidCatch(error, errorInfo) {
    console.error('App Error Boundary caught an error:', error, errorInfo);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-background flex items-center justify-center" role="alert">
          <div className="text-center max-w-md mx-auto p-6">
            <h1 className="text-2xl font-bold text-foreground mb-4">Something went wrong</h1>
            <p className="text-muted-foreground mb-6">We're sorry, but something unexpected happened. Please refresh the page to try again.</p>
            <button 
              onClick={() => window.location.reload()}
              className="bg-primary text-primary-foreground px-6 py-2 rounded-lg hover:bg-primary/90 focus-ring-primary"
            >
              Refresh Page
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}

function App() {
  return (
    <AppErrorBoundary>
      <AuthProvider>
        <Router>
          {/* Skip navigation link for accessibility */}
          <a href="#main-content" className="skip-link">
            Skip to main content
          </a>
          
          {/* App routes with Suspense for code splitting */}
          <Suspense fallback={<LoadingSpinner />}>
            <Routes>
              {/* Anyone can access these pages */}
              <Route 
                path="/" 
                element={
                  <main id="main-content">
                    <LandingPage />
                  </main>
                } 
              />
              
              {/* Login page - but if you're already logged in, skip to dashboard */}
              <Route 
                path="/auth" 
                element={
                  <main id="main-content">
                    <ProtectedRoute requireAuth={false}>
                      <CyberAuthPage />
                    </ProtectedRoute>
                  </main>
                } 
              />
              
              {/* My main dashboard - works even without login, just with limited features */}
              <Route 
                path="/dashboard" 
                element={
                  <main id="main-content">
                    <DashboardPage />
                  </main>
                } 
              />
              
              {/* Secret debug page to test if my local database is working */}
              <Route 
                path="/debug" 
                element={
                  <main id="main-content">
                    <LocalDatabaseDebugger />
                  </main>
                } 
              />
              
              {/* 404 Page */}
              <Route 
                path="*" 
                element={
                  <main id="main-content" className="min-h-screen bg-background flex items-center justify-center">
                    <div className="text-center max-w-md mx-auto p-6" role="main">
                      <h1 className="text-4xl font-bold text-foreground mb-4">404</h1>
                      <p className="text-muted-foreground mb-6">Sorry, we couldn't find the page you're looking for.</p>
                      <a 
                        href="/"
                        className="bg-primary text-primary-foreground px-6 py-2 rounded-lg hover:bg-primary/90 focus-ring-primary inline-block"
                      >
                        Go Home
                      </a>
                    </div>
                  </main>
                } 
              />
            </Routes>
          </Suspense>
        </Router>
      </AuthProvider>
    </AppErrorBoundary>
  );
}

export default App;
