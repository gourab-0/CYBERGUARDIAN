import { Shield, Activity, AlertCircle } from "lucide-react"
import { useState, useEffect } from "react"
import { useAuth } from "../../contexts/AuthContext"
import apiService from "../../services/api"

export function DashboardHeader() {
  const { user } = useAuth()
  const [apiUsage, setApiUsage] = useState({ requests_used: 0, total_limit: 25, requests_remaining: 25 })
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    const fetchApiUsage = async () => {
      try {
        // Add cache-busting parameter to ensure fresh data
        const response = await apiService.get(`/usage?_t=${Date.now()}`)
        if (response.success) {
          setApiUsage(response.data)
        }
      } catch (error) {
        console.error('Failed to fetch API usage:', error)
      } finally {
        setLoading(false)
      }
    }

    fetchApiUsage()
    // Refresh every 30 seconds
    const interval = setInterval(fetchApiUsage, 30000)
    return () => clearInterval(interval)
  }, [])

  const usagePercentage = (apiUsage.requests_used / apiUsage.total_limit) * 100
  const isNearLimit = usagePercentage > 80
  const isAtLimit = usagePercentage >= 100

  return (
    <header className="fixed top-0 left-0 right-0 z-50 border-b border-border bg-card/50 backdrop-blur-sm">
      <div className="flex items-center justify-between px-6 py-4">
        <div className="flex items-center space-x-2">
          <Shield className="h-8 w-8 text-primary animate-pulse-glow" />
          <div>
            <h1 className="text-xl font-bold text-foreground">CYBERGUARDIAN</h1>
            <p className="text-sm text-muted-foreground">Advanced Cybersecurity Platform</p>
          </div>
        </div>
        
        {/* API Usage Tracker */}
        <div className="flex items-center space-x-4">
          <div className={`flex items-center space-x-2 px-3 py-2 rounded-lg backdrop-blur-sm ${
            isAtLimit ? 'bg-red-900/30 border border-red-500/50' :
            isNearLimit ? 'bg-yellow-900/30 border border-yellow-500/50' :
            'bg-slate-800/50 border border-slate-600/50'
          }`}>
            {isAtLimit ? (
              <AlertCircle className="h-4 w-4 text-red-400" />
            ) : (
              <Activity className="h-4 w-4 text-cyan-400" />
            )}
            <div className="text-right">
              <div className="text-xs font-medium text-white">
                {loading ? 'Loading...' : `${apiUsage.requests_remaining}/${apiUsage.total_limit}`}
              </div>
              <div className="text-xs text-gray-400">Daily API Requests</div>
            </div>
            <div className="ml-2">
              <div className="w-16 h-2 bg-slate-700 rounded-full overflow-hidden">
                <div 
                  className={`h-full transition-all duration-300 ${
                    isAtLimit ? 'bg-red-500' :
                    isNearLimit ? 'bg-yellow-500' :
                    'bg-cyan-500'
                  }`}
                  style={{ width: `${Math.min(usagePercentage, 100)}%` }}
                />
              </div>
            </div>
          </div>
        </div>
      </div>
    </header>
  )
}


