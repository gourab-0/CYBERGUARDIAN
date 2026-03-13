// \"use client\" - removed for React app

import { useState, useEffect, useMemo, useCallback, memo } from "react"
import { Card, CardContent, CardHeader, CardTitle } from "../ui/card"
import { Badge } from "../ui/badge"
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, BarChart, Bar } from "recharts"
import apiService from "../../services/api"
import { useAuth } from "../../contexts/AuthContext"
import { DEMO_STATS, DEMO_SCAN_HISTORY, DEMO_TOTAL_SCANS, DEMO_USER_ACTIVITY } from "../../data/demoData"

// Function to process Local API scan history data for charts
const processScanHistoryData = (threats: any[], phishing: any[], vulns: any[]) => {
  const weekData = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'].map(day => ({ 
    name: day, 
    threats: 0, 
    phishing: 0, 
    vulnerabilities: 0,
    scans: 0 
  }))
  
  const now = new Date()
  
  // Process threat analyses
  threats.forEach((analysis: any) => {
    const analysisDate = new Date(analysis.analysis_timestamp)
    const daysDiff = Math.floor((now.getTime() - analysisDate.getTime()) / (1000 * 60 * 60 * 24))
    
    if (daysDiff < 7) {
      const dayIndex = (6 - daysDiff + now.getDay()) % 7
      if (dayIndex >= 0 && dayIndex < 7) {
        weekData[dayIndex].scans++
        weekData[dayIndex].threats += analysis.threats?.length || 0
      }
    }
  })
  
  // Process phishing detections
  phishing.forEach((detection: any) => {
    const detectionDate = new Date(detection.detected_at)
    const daysDiff = Math.floor((now.getTime() - detectionDate.getTime()) / (1000 * 60 * 60 * 24))
    
    if (daysDiff < 7) {
      const dayIndex = (6 - daysDiff + now.getDay()) % 7
      if (dayIndex >= 0 && dayIndex < 7) {
        weekData[dayIndex].scans++
        if (detection.is_phishing) {
          weekData[dayIndex].phishing++
        }
      }
    }
  })
  
  // Process vulnerability scans
  vulns.forEach((scan: any) => {
    const scanDate = new Date(scan.created_at)
    const daysDiff = Math.floor((now.getTime() - scanDate.getTime()) / (1000 * 60 * 60 * 24))
    
    if (daysDiff < 7) {
      const dayIndex = (6 - daysDiff + now.getDay()) % 7
      if (dayIndex >= 0 && dayIndex < 7) {
        weekData[dayIndex].scans++
        weekData[dayIndex].vulnerabilities += scan.total_vulnerabilities || 0
      }
    }
  })
  
  return weekData
}

// Function to get weekly scan totals
const processWeeklyScanData = (threats: any[], phishing: any[], vulns: any[]) => {
  const weeklyData = Array.from({length: 7}, (_, i) => ({ 
    name: `Week ${i + 1}`, 
    scans: 0 
  }))
  
  const now = new Date()
  const allScans = [
    ...threats.map(t => ({ date: new Date(t.analysis_timestamp) })),
    ...phishing.map(p => ({ date: new Date(p.detected_at) })),
    ...vulns.map(v => ({ date: new Date(v.created_at) }))
  ]
  
  allScans.forEach((scan) => {
    const weeksDiff = Math.floor((now.getTime() - scan.date.getTime()) / (1000 * 60 * 60 * 24 * 7))
    
    if (weeksDiff >= 0 && weeksDiff < 7) {
      weeklyData[6 - weeksDiff].scans++
    }
  })
  
  return weeklyData
}

// Function to get recent user activity from Local API data
const processUserActivity = (threats: any[], phishing: any[], vulns: any[]) => {
  const allActivity = [
    ...threats.slice(0, 3).map(t => ({
      id: t.id,
      action: 'threat analysis completed',
      target: t.target,
      time: new Date(t.analysis_timestamp).toLocaleTimeString(),
      status: t.risk_level || 'completed',
      type: 'threat-scan'
    })),
    ...phishing.slice(0, 3).map(p => ({
      id: p.id,
      action: 'phishing scan completed',
      target: p.url,
      time: new Date(p.detected_at).toLocaleTimeString(),
      status: p.is_phishing ? 'blocked' : 'clean',
      type: 'phishing-scan'
    })),
    ...vulns.slice(0, 3).map(v => ({
      id: v.id,
      action: 'vulnerability scan completed',
      target: v.target_url,
      time: new Date(v.created_at).toLocaleTimeString(),
      status: v.status || 'completed',
      type: 'vulnerability-scan'
    }))
  ]
  
  return allActivity.slice(0, 5)
}

export function DashboardHome() {
  const { user, isAuthenticated } = useAuth()
  const [stats, setStats] = useState({
    total_scans: 0,
    threats_detected: 0,
    phishing_attempts: 0,
    vulnerabilities: 0
  })
  const [loading, setLoading] = useState(true)
  const [scanHistoryData, setScanHistoryData] = useState<any[]>([])
  const [totalScansData, setTotalScansData] = useState<any[]>([])
  const [userActivity, setUserActivity] = useState<any[]>([])
  
  useEffect(() => {
    const loadData = async () => {
      try {
        setLoading(true)
        
        // If user is not authenticated, show demo data
        if (!isAuthenticated) {
          console.log('Loading demo data for guest user...')
          setStats(DEMO_STATS)
          setScanHistoryData(DEMO_SCAN_HISTORY)
          setTotalScansData(DEMO_TOTAL_SCANS)
          setUserActivity(DEMO_USER_ACTIVITY)
          setLoading(false)
          return
        }
        
        // For authenticated users, load real data from Local API
        console.log('Loading dashboard data from Local API for authenticated user...')
        
        const response = await apiService.getDashboardData()
        
        if (response.success && response.data) {
          const { stats, threats, phishing, vulnerabilities } = response.data
          
          setStats({
            total_scans: stats.total_scans || 0,
            threats_detected: stats.threats_detected || 0,
            phishing_attempts: stats.phishing_attempts || 0,
            vulnerabilities: stats.vulnerabilities || 0
          })
          
          // Update chart data using the processing functions
          setScanHistoryData(processScanHistoryData(threats, phishing, vulnerabilities))
          setTotalScansData(processWeeklyScanData(threats, phishing, vulnerabilities))
          setUserActivity(processUserActivity(threats, phishing, vulnerabilities))
        }
        
      } catch (error) {
        console.error('Failed to load API data:', error)
        // Set fallback empty data
        setStats({
          total_scans: 0,
          threats_detected: 0,
          phishing_attempts: 0,
          vulnerabilities: 0
        })
        setScanHistoryData(['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'].map(day => ({ name: day, threats: 0, phishing: 0, scans: 0 })))
        setTotalScansData(Array.from({length: 7}, (_, i) => ({ name: `Week ${i + 1}`, scans: 0 })))
        setUserActivity([])
      } finally {
        setLoading(false)
      }
    }
    
    // Load data immediately
    loadData()
    
    // Only refresh data for authenticated users every 10 seconds
    let interval: number | null = null
    if (isAuthenticated) {
      interval = window.setInterval(loadData, 10000)
    }
    
    return () => {
      if (interval) {
        window.clearInterval(interval)
      }
    }
  }, [isAuthenticated, user])
  
  
  return (
    <div className="space-y-6 p-6">
      <div className="text-center">
        <h1 className="text-4xl font-bold text-cyan-400 bg-gradient-to-r from-cyan-400 via-purple-400 to-pink-400 bg-clip-text text-transparent mb-2 [&:not(:has(.bg-clip-text))]:text-cyan-400">
          SCAN STATISTICS
        </h1>
        {!isAuthenticated && (
          <div className="inline-flex items-center px-3 py-1 rounded-full bg-purple-900/50 border border-purple-500/30 text-purple-300 text-sm font-medium mt-2">
            <span className="mr-2">👁️</span>
            Demo Mode - Login to see your real data
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
        <Card className="bg-slate-900/50 border-cyan-500/30 backdrop-blur-sm">
          <CardContent className="p-6">
            <div className="flex items-center justify-center mb-4">
              <div className="relative w-20 h-20">
                <svg className="w-20 h-20 transform -rotate-90" viewBox="0 0 36 36">
                  <path
                    d="m18,2.0845 a 15.9155,15.9155 0 0,1 0,31.831 a 15.9155,15.9155 0 0,1 0,-31.831"
                    fill="none"
                    stroke="rgb(30 41 59)"
                    strokeWidth="2"
                  />
                  <path
                    d="m18,2.0845 a 15.9155,15.9155 0 0,1 0,31.831 a 15.9155,15.9155 0 0,1 0,-31.831"
                    fill="none"
                    stroke="rgb(236 72 153)"
                    strokeWidth="2"
                    strokeDasharray="0, 100"
                    className="animate-pulse"
                  />
                </svg>
                <div className="absolute inset-0 flex items-center justify-center">
                  <span className="text-2xl font-bold text-pink-400">{loading ? '...' : stats.threats_detected}</span>
                </div>
              </div>
            </div>
            <div className="text-center">
              <p className="text-pink-400 font-semibold">Threats</p>
              <p className="text-gray-400 text-sm">detected</p>
            </div>
          </CardContent>
        </Card>

        <Card className="bg-slate-900/50 border-cyan-500/30 backdrop-blur-sm">
          <CardContent className="p-6">
            <div className="flex items-center justify-center mb-4">
              <div className="relative w-20 h-20">
                <svg className="w-20 h-20 transform -rotate-90" viewBox="0 0 36 36">
                  <path
                    d="m18,2.0845 a 15.9155,15.9155 0 0,1 0,31.831 a 15.9155,15.9155 0 0,1 0,-31.831"
                    fill="none"
                    stroke="rgb(30 41 59)"
                    strokeWidth="2"
                  />
                  <path
                    d="m18,2.0845 a 15.9155,15.9155 0 0,1 0,31.831 a 15.9155,15.9155 0 0,1 0,-31.831"
                    fill="none"
                    stroke="rgb(34 197 94)"
                    strokeWidth="2"
                    strokeDasharray="0, 100"
                    className="animate-pulse"
                  />
                </svg>
                <div className="absolute inset-0 flex items-center justify-center">
                  <span className="text-2xl font-bold text-red-400">{loading ? '...' : stats.phishing_attempts}</span>
                </div>
              </div>
            </div>
            <div className="text-center">
              <p className="text-red-400 font-semibold">Phishing</p>
              <p className="text-gray-400 text-sm">attempts</p>
            </div>
          </CardContent>
        </Card>

        <Card className="bg-slate-900/50 border-cyan-500/30 backdrop-blur-sm">
          <CardContent className="p-6">
            <div className="flex items-center justify-center mb-4">
              <div className="relative w-20 h-20">
                <svg className="w-20 h-20 transform -rotate-90" viewBox="0 0 36 36">
                  <path
                    d="m18,2.0845 a 15.9155,15.9155 0 0,1 0,31.831 a 15.9155,15.9155 0 0,1 0,-31.831"
                    fill="none"
                    stroke="rgb(30 41 59)"
                    strokeWidth="2"
                  />
                  <path
                    d="m18,2.0845 a 15.9155,15.9155 0 0,1 0,31.831 a 15.9155,15.9155 0 0,1 0,-31.831"
                    fill="none"
                    stroke="rgb(99 102 241)"
                    strokeWidth="2"
                    strokeDasharray="0, 100"
                    className="animate-pulse"
                  />
                </svg>
                <div className="absolute inset-0 flex items-center justify-center">
                  <span className="text-2xl font-bold text-indigo-400">{loading ? '...' : stats.vulnerabilities}</span>
                </div>
              </div>
            </div>
            <div className="text-center">
              <p className="text-indigo-400 font-semibold">Vulnerability</p>
              <p className="text-gray-400 text-sm">vulnerable</p>
            </div>
          </CardContent>
        </Card>

        <Card className="bg-slate-900/50 border-cyan-500/30 backdrop-blur-sm">
          <CardContent className="p-6">
            <div className="flex items-center justify-center mb-4">
              <div className="relative w-20 h-20">
                <svg className="w-20 h-20 transform -rotate-90" viewBox="0 0 36 36">
                  <path
                    d="m18,2.0845 a 15.9155,15.9155 0 0,1 0,31.831 a 15.9155,15.9155 0 0,1 0,-31.831"
                    fill="none"
                    stroke="rgb(30 41 59)"
                    strokeWidth="2"
                  />
                  <path
                    d="m18,2.0845 a 15.9155,15.9155 0 0,1 0,31.831 a 15.9155,15.9155 0 0,1 0,-31.831"
                    fill="none"
                    stroke="rgb(34 197 94)"
                    strokeWidth="2"
                    strokeDasharray="0, 100"
                    className="animate-pulse"
                  />
                </svg>
                <div className="absolute inset-0 flex items-center justify-center">
                  <span className="text-xl font-bold text-cyan-400">{loading ? '...' : stats.total_scans}</span>
                </div>
              </div>
            </div>
            <div className="text-center">
              <p className="text-cyan-400 font-semibold">Scans</p>
              <p className="text-gray-400 text-sm">conducted</p>
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card className="bg-slate-900/50 border-cyan-500/30 backdrop-blur-sm">
          <CardHeader>
            <CardTitle className="text-cyan-400 text-xl">
              {isAuthenticated ? "USER HISTORY" : "DEMO SCAN HISTORY"}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <ResponsiveContainer width="100%" height={300}>
              <LineChart data={scanHistoryData}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgb(30 41 59)" />
                <XAxis
                  dataKey="name"
                  axisLine={false}
                  tickLine={false}
                  tick={{ fill: "rgb(148 163 184)", fontSize: 12 }}
                />
                <YAxis hide />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "rgb(15 23 42)",
                    border: "1px solid rgb(34 197 94)",
                    borderRadius: "8px",
                  }}
                />
                <Line
                  type="monotone"
                  dataKey="threats"
                  stroke="rgb(236 72 153)"
                  strokeWidth={3}
                  dot={{ fill: "rgb(236 72 153)", strokeWidth: 2, r: 4 }}
                  activeDot={{ r: 6, stroke: "rgb(236 72 153)", strokeWidth: 2 }}
                />
                <Line
                  type="monotone"
                  dataKey="phishing"
                  stroke="rgb(239 68 68)"
                  strokeWidth={3}
                  dot={{ fill: "rgb(239 68 68)", strokeWidth: 2, r: 4 }}
                  activeDot={{ r: 6, stroke: "rgb(239 68 68)", strokeWidth: 2 }}
                />
                <Line
                  type="monotone"
                  dataKey="vulnerabilities"
                  stroke="rgb(249 115 22)"
                  strokeWidth={3}
                  dot={{ fill: "rgb(249 115 22)", strokeWidth: 2, r: 4 }}
                  activeDot={{ r: 6, stroke: "rgb(249 115 22)", strokeWidth: 2 }}
                />
                <Line
                  type="monotone"
                  dataKey="scans"
                  stroke="rgb(34 197 94)"
                  strokeWidth={3}
                  dot={{ fill: "rgb(34 197 94)", strokeWidth: 2, r: 4 }}
                  activeDot={{ r: 6, stroke: "rgb(34 197 94)", strokeWidth: 2 }}
                />
              </LineChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card className="bg-slate-900/50 border-cyan-500/30 backdrop-blur-sm">
          <CardHeader>
            <CardTitle className="text-cyan-400 text-xl">
              {isAuthenticated ? "TOTAL SCANS" : "DEMO WEEKLY SCANS"}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={totalScansData}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgb(30 41 59)" />
                <XAxis
                  dataKey="name"
                  axisLine={false}
                  tickLine={false}
                  tick={{ fill: "rgb(148 163 184)", fontSize: 12 }}
                />
                <YAxis hide />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "rgb(15 23 42)",
                    border: "1px solid rgb(34 197 94)",
                    borderRadius: "8px",
                  }}
                />
                <Bar dataKey="scans" fill="url(#barGradient)" radius={[4, 4, 0, 0]} />
                <defs>
                  <linearGradient id="barGradient" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="rgb(34 197 94)" />
                    <stop offset="100%" stopColor="rgb(6 182 212)" />
                  </linearGradient>
                </defs>
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
      </div>

      <Card className="bg-slate-900/50 border-cyan-500/30 backdrop-blur-sm">
        <CardHeader>
          <CardTitle className="text-cyan-400 text-xl">
            {isAuthenticated ? "USER ACTIVITY" : "DEMO ACTIVITY FEED"}
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="space-y-4">
            {userActivity.length === 0 ? (
              <div className="text-center py-8">
                <div className="w-16 h-16 rounded-full bg-gradient-to-r from-cyan-500/20 to-purple-500/20 flex items-center justify-center mx-auto mb-4">
                  <div className="w-8 h-8 rounded-full bg-slate-600" />
                </div>
                <p className="text-gray-400 font-medium">No activity yet</p>
                <p className="text-gray-500 text-sm mt-2">Start scanning to see your activity here</p>
              </div>
            ) : (
              userActivity.map((activity, index) => (
                <div
                  key={index}
                  className="flex items-center space-x-4 p-3 rounded-lg bg-slate-800/50 border border-slate-700/50"
                >
                  <div className="w-8 h-8 rounded-full bg-gradient-to-r from-cyan-500 to-purple-500 flex items-center justify-center">
                    <div className="w-3 h-3 rounded-full bg-white animate-pulse" />
                  </div>
                  <div className="flex-1">
                    <p className="text-gray-300 font-medium">{activity.action}</p>
                    <p className="text-cyan-400 text-sm">{activity.target}</p>
                  </div>
                  <div className="text-right">
                    <Badge
                      variant="outline"
                      className={`
                        ${activity.status === "blocked" ? "border-red-500 text-red-400" : ""}
                        ${activity.status === "warning" ? "border-yellow-500 text-yellow-400" : ""}
                        ${activity.status === "medium" ? "border-orange-500 text-orange-400" : ""}
                        ${activity.status === "clean" ? "border-green-500 text-green-400" : ""}
                      `}
                    >
                      {activity.status}
                    </Badge>
                    <p className="text-gray-500 text-xs mt-1">{activity.time}</p>
                  </div>
                </div>
              ))
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  )
}


