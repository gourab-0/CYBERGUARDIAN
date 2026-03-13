import { useState, useEffect } from "react"
import { Card, CardContent, CardHeader, CardTitle } from "../ui/card"
import { Input } from "../ui/input"
import { Button } from "../ui/button"
import { Badge } from "../ui/badge"
import { Progress } from "../ui/progress"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "../ui/dialog"
import { Search, AlertTriangle, Mail, Shield, UserX, Globe, Lock, Activity, Target, CheckCircle } from "lucide-react"
import { PieChart, Pie, Cell, ResponsiveContainer, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, Legend } from 'recharts'
import apiService from "../../services/api"
import { useAuth } from "../../contexts/AuthContext"


interface PhishingResult {
  confidence: number;
  is_phishing: boolean;
  domain_info: {
    age: string;
    registrar: string;
    country: string;
    dns_info?: {
      ip_address: string;
      dns_resolved: boolean;
      has_mx_record: boolean;
    };
    ssl_info?: {
      has_ssl: boolean;
      issuer: string;
      valid: boolean;
      expires: string;
    };
  };
  url_analysis?: {
    protocol: string;
    domain: string;
    url_length: number;
    subdomain_count: number;
  };
  threat_intelligence?: {
    overall_risk_level: string;
    phishtank_verified: boolean;
    ml_analysis_confidence: number;
  };
  risk_factors: string[];
}

export function PhishingDetector(): JSX.Element {
  const [url, setUrl] = useState("")
  const [isScanning, setIsScanning] = useState(false)
  const [results, setResults] = useState<PhishingResult | null>(null)
  const [showWarning, setShowWarning] = useState(false)
  const authContext = useAuth()
  const user = authContext.user as any
  const isAuthenticated = authContext.isAuthenticated
  
  // Prevent body scroll when popup is open
  useEffect(() => {
    if (showWarning) {
      document.body.style.overflow = 'hidden'
    } else {
      document.body.style.overflow = 'unset'
    }
    
    // Cleanup on unmount
    return () => {
      document.body.style.overflow = 'unset'
    }
  }, [showWarning])
  
  // Handle ESC key to close popup
  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        if (showWarning) {
          setShowWarning(false)
        }
      }
    }
    
    if (showWarning) {
      document.addEventListener('keydown', handleKeyDown)
    }
    
    return () => {
      document.removeEventListener('keydown', handleKeyDown)
    }
  }, [showWarning])
  
  // Helper functions for threat levels and colors
  const getThreatLevel = (confidence: number) => {
    if (confidence > 80) return 'critical'
    if (confidence > 60) return 'high' 
    if (confidence >= 40) return 'medium'
    return 'low'
  }
  
  const getThreatLevelColor = (level: string) => {
    switch (level?.toLowerCase()) {
      case 'critical': return { bg: 'bg-red-600', text: 'text-red-400', border: 'border-red-500' }
      case 'high': return { bg: 'bg-orange-600', text: 'text-orange-400', border: 'border-orange-500' }
      case 'medium': return { bg: 'bg-yellow-600', text: 'text-yellow-400', border: 'border-yellow-500' }
      case 'low': return { bg: 'bg-green-600', text: 'text-green-400', border: 'border-green-500' }
      default: return { bg: 'bg-gray-600', text: 'text-gray-400', border: 'border-gray-500' }
    }
  }

  const handleScan = async () => {
    if (!url) return

    setIsScanning(true)
    setResults(null)
    
    try {
      const response = await apiService.scanPhishing(url)
      const scanResult = response.data
      
      setResults(scanResult)
      
      // Show warning for any phishing detection
      if (scanResult.is_phishing) {
        console.log('🚨 DEBUG: Setting showWarning to true - should show Dialog popup')
        setShowWarning(true)
      }
      
      // Only save to my database if the user is logged in
      if (isAuthenticated && user && user.id) {
        try {
          // Store phishing detection via Local API
          const phishingDetection = {
            url: url,
            is_phishing: scanResult.is_phishing,
            confidence: Math.min(0.9999, Math.max(0.0001, scanResult.confidence / 100)), // Convert percentage to decimal and clamp
            features: scanResult,
            detected_at: new Date().toISOString()
          }
          
          await apiService.saveScanResult('phishing', phishingDetection)
          console.log('Phishing detection stored successfully via Local API')
          
          // Create security report via Local API
          const securityReport = {
            report_type: 'threat_summary',
            title: `Phishing Detection - ${url}`,
            content: {
              type: 'phishing-scan',
              target: url,
              results: scanResult,
              summary: {
                totalThreats: scanResult.is_phishing ? 1 : 0,
                totalVulnerabilities: 0,
                overallScore: Math.round((1 - scanResult.confidence) * 100)
              }
            },
            generated_at: new Date().toISOString()
          }
          
          await apiService.saveScanResult('report', securityReport)
          console.log('Security report created successfully via Local API')
          
        } catch (error) {
          console.error('Failed to store in local database:', error)
        }
      } else {
        console.warn('User not authenticated - scan results not saved to database')
      }
      
    } catch (error: any) {
      console.error('Phishing scan failed:', error)
      alert(`Scan failed: ${error?.message || 'Unknown error occurred'}`)
    } finally {
      setIsScanning(false)
    }
  }

  return (
    <div className="space-y-6">
      <div className="text-center">
        <h1 className="text-3xl font-bold text-white mb-2">Phishing Detector</h1>
        <p className="text-gray-400">Analyze URLs and emails for phishing attempts</p>
        {!isAuthenticated && (
          <div className="mt-4 p-3 bg-yellow-900/20 border border-yellow-600 rounded-lg">
            <div className="flex items-center justify-center gap-2 text-yellow-400">
              <UserX className="h-4 w-4" />
              <span className="text-sm">Not signed in - scan results won't be saved to your history</span>
            </div>
          </div>
        )}
      </div>

      <Card className="bg-slate-800/50 border-slate-700">
        <CardHeader>
          <CardTitle className="text-white flex items-center gap-2">
            <Mail className="h-5 w-5 text-red-400" />
            Phishing Analysis
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex gap-2">
            <Input
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="Enter URL or email to analyze"
              className="bg-slate-700 border-slate-600 text-white"
            />
            <Button onClick={handleScan} disabled={isScanning || !url} className="bg-red-600 hover:bg-red-700">
              {isScanning ? (
                <>
                  <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-white mr-2"></div>
                  Analyzing...
                </>
              ) : (
                <>
                  <Search className="h-4 w-4 mr-2" />
                  Analyze
                </>
              )}
            </Button>
          </div>
        </CardContent>
      </Card>
      <Dialog open={showWarning} onOpenChange={setShowWarning}>
        <DialogContent className="sm:max-w-md bg-slate-900 border-red-500/50">
          <DialogHeader>
            <DialogTitle className="flex items-center space-x-2 text-red-400">
              <AlertTriangle className="h-5 w-5" />
              <span>Phishing Warning - Dialog Popup</span>
            </DialogTitle>
            <DialogDescription className="text-gray-300">
              This URL appears to be a phishing attempt with {results?.confidence}% confidence. Please proceed with
              caution.
            </DialogDescription>
          </DialogHeader>
          <div className="flex justify-center mt-4">
            <Button onClick={() => setShowWarning(false)} className="bg-red-600 hover:bg-red-700 text-white">
              Understood
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {results && (
        <div className="space-y-6">
          {/* Phishing Analysis Overview with Graphs */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <Card className={`bg-slate-800/50 border-2 ${getThreatLevelColor(getThreatLevel(results.confidence)).border}`}>
              <CardHeader>
                <CardTitle className="text-white flex items-center gap-2">
                  <Target className={`h-5 w-5 ${getThreatLevelColor(getThreatLevel(results.confidence)).text}`} />
                  Phishing Risk Analysis
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="text-center mb-4">
                  <div className={`text-4xl font-bold ${getThreatLevelColor(getThreatLevel(results.confidence)).text} mb-2 uppercase`}>
                    {getThreatLevel(results.confidence)}
                  </div>
                  <Badge className={`${getThreatLevelColor(getThreatLevel(results.confidence)).bg} text-white px-4 py-1 text-sm`}>
                    Risk Level
                  </Badge>
                </div>
                <div className="h-64">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={[
                          { name: 'Phishing Risk', value: results.confidence, color: getThreatLevel(results.confidence) === 'critical' ? '#ef4444' : getThreatLevel(results.confidence) === 'high' ? '#f97316' : getThreatLevel(results.confidence) === 'medium' ? '#eab308' : '#3b82f6' },
                          { name: 'Safe Level', value: 100 - results.confidence, color: '#22c55e' }
                        ]}
                        cx="50%"
                        cy="50%"
                        innerRadius={60}
                        outerRadius={100}
                        dataKey="value"
                      >
                        {[
                          { name: 'Phishing Risk', value: results.confidence, color: getThreatLevel(results.confidence) === 'critical' ? '#ef4444' : getThreatLevel(results.confidence) === 'high' ? '#f97316' : getThreatLevel(results.confidence) === 'medium' ? '#eab308' : '#3b82f6' },
                          { name: 'Safe Level', value: 100 - results.confidence, color: '#22c55e' }
                        ].map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip 
                        contentStyle={{ backgroundColor: '#1e293b', border: '1px solid #475569', borderRadius: '8px' }}
                        formatter={(value) => [`${value}%`, 'Confidence']}
                      />
                      <Legend 
                        wrapperStyle={{ color: '#e2e8f0' }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              </CardContent>
            </Card>

            <Card className="bg-slate-800/50 border-slate-700">
              <CardHeader>
                <CardTitle className="text-white flex items-center gap-2">
                  <Activity className={`h-5 w-5 ${getThreatLevelColor(getThreatLevel(results.confidence)).text}`} />
                  Detection Confidence
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="text-center mb-4">
                  <div className={`text-4xl font-bold ${getThreatLevelColor(getThreatLevel(results.confidence)).text} mb-2`}>
                    {results.confidence}%
                  </div>
                  <div className="text-gray-400 text-sm">Phishing Probability</div>
                </div>
                <div className="mb-4">
                  <Progress 
                    value={results.confidence} 
                    className="h-3"
                  />
                  <div className="flex justify-between text-xs text-gray-400 mt-1">
                    <span>0%</span>
                    <span>Low (40)</span>
                    <span>Med (60)</span>
                    <span>High (80)</span>
                    <span>100%</span>
                  </div>
                </div>
                <div className="h-48">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={[{name: 'Phishing Risk', confidence: results.confidence, safe: 100 - results.confidence}]}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                      <XAxis dataKey="name" axisLine={false} tickLine={false} tick={{ fill: '#9ca3af', fontSize: 12 }} />
                      <YAxis hide />
                      <Tooltip 
                        contentStyle={{ backgroundColor: '#1e293b', border: '1px solid #475569', borderRadius: '8px' }}
                      />
                      <Bar 
                        dataKey="confidence" 
                        fill={getThreatLevel(results.confidence) === 'critical' ? '#ef4444' : getThreatLevel(results.confidence) === 'high' ? '#f97316' : getThreatLevel(results.confidence) === 'medium' ? '#eab308' : '#3b82f6'} 
                        radius={[4, 4, 0, 0]} 
                      />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Enhanced Domain Information */}
          <Card className="bg-slate-800/50 border-slate-700">
            <CardHeader>
              <CardTitle className="text-white flex items-center gap-2">
                <Globe className="h-5 w-5 text-blue-400" />
                Domain & Technical Analysis
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
                {/* Basic Domain Info */}
                <div className="bg-slate-700/50 rounded-lg p-4">
                  <h4 className="text-blue-400 font-medium mb-3 flex items-center gap-2">
                    <Globe className="h-4 w-4" />
                    Domain Information
                  </h4>
                  <div className="space-y-2 text-sm">
                    <div className="flex justify-between">
                      <span className="text-gray-400">Domain:</span>
                      <span className="text-white font-mono">{results.url_analysis?.domain || 'Unknown'}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-gray-400">Age:</span>
                      <span className="text-white">{results.domain_info.age}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-gray-400">Registrar:</span>
                      <span className="text-white">{results.domain_info.registrar}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-gray-400">Country:</span>
                      <span className="text-white">{results.domain_info.country}</span>
                    </div>
                  </div>
                </div>

                {/* DNS Information */}
                {results.domain_info.dns_info && (
                  <div className="bg-slate-700/50 rounded-lg p-4">
                    <h4 className="text-green-400 font-medium mb-3 flex items-center gap-2">
                      <Activity className="h-4 w-4" />
                      DNS Analysis
                    </h4>
                    <div className="space-y-2 text-sm">
                      <div className="flex justify-between">
                        <span className="text-gray-400">IP Address:</span>
                        <span className="text-white font-mono">{results.domain_info.dns_info.ip_address}</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-gray-400">DNS Resolved:</span>
                        <Badge variant={results.domain_info.dns_info.dns_resolved ? "secondary" : "destructive"} className="text-xs">
                          {results.domain_info.dns_info.dns_resolved ? 'Yes' : 'No'}
                        </Badge>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-gray-400">MX Record:</span>
                        <Badge variant={results.domain_info.dns_info.has_mx_record ? "secondary" : "outline"} className="text-xs">
                          {results.domain_info.dns_info.has_mx_record ? 'Present' : 'Missing'}
                        </Badge>
                      </div>
                    </div>
                  </div>
                )}

                {/* SSL Information */}
                {results.domain_info.ssl_info && (
                  <div className="bg-slate-700/50 rounded-lg p-4">
                    <h4 className="text-purple-400 font-medium mb-3 flex items-center gap-2">
                      <Lock className="h-4 w-4" />
                      SSL Certificate
                    </h4>
                    <div className="space-y-2 text-sm">
                      <div className="flex justify-between">
                        <span className="text-gray-400">SSL Status:</span>
                        <Badge variant={results.domain_info.ssl_info.has_ssl ? "secondary" : "destructive"} className="text-xs">
                          {results.domain_info.ssl_info.has_ssl ? 'Enabled' : 'Disabled'}
                        </Badge>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-gray-400">Valid:</span>
                        <Badge variant={results.domain_info.ssl_info.valid ? "secondary" : "destructive"} className="text-xs">
                          {results.domain_info.ssl_info.valid ? 'Valid' : 'Invalid'}
                        </Badge>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-gray-400">Issuer:</span>
                        <span className="text-white text-xs">{results.domain_info.ssl_info.issuer}</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-gray-400">Expires:</span>
                        <span className="text-white text-xs">{results.domain_info.ssl_info.expires}</span>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </CardContent>
          </Card>

          {/* URL Analysis */}
          {results.url_analysis && (
            <Card className="bg-slate-800/50 border-slate-700">
              <CardHeader>
                <CardTitle className="text-white flex items-center gap-2">
                  <Shield className="h-5 w-5 text-yellow-400" />
                  URL Structure Analysis
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                  <div className="bg-slate-700/50 rounded-lg p-4 text-center">
                    <div className="text-2xl font-bold text-white mb-1">{results.url_analysis.protocol.toUpperCase()}</div>
                    <div className="text-gray-400 text-sm">Protocol</div>
                  </div>
                  <div className="bg-slate-700/50 rounded-lg p-4 text-center">
                    <div className="text-2xl font-bold text-white mb-1">{results.url_analysis.url_length}</div>
                    <div className="text-gray-400 text-sm">URL Length</div>
                  </div>
                  <div className="bg-slate-700/50 rounded-lg p-4 text-center">
                    <div className="text-2xl font-bold text-white mb-1">{results.url_analysis.subdomain_count}</div>
                    <div className="text-gray-400 text-sm">Subdomains</div>
                  </div>
                  <div className="bg-slate-700/50 rounded-lg p-4 text-center">
                    <div className={`text-2xl font-bold mb-1 ${
                      results.is_phishing ? 'text-red-400' : 'text-green-400'
                    }`}>
                      {results.is_phishing ? 'RISKY' : 'SAFE'}
                    </div>
                    <div className="text-gray-400 text-sm">Overall</div>
                  </div>
                </div>
              </CardContent>
            </Card>
          )}

          {/* Enhanced Risk Factors Analysis */}
          <Card className="bg-slate-800/50 border-slate-700">
            <CardHeader>
              <CardTitle className="text-white flex items-center gap-2">
                <AlertTriangle className="h-5 w-5 text-yellow-400" />
                Risk Factors Analysis
                <Badge variant="outline" className="ml-2">
                  {results.risk_factors?.length || 0} Factors
                </Badge>
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-6">
                {/* Risk Level Summary */}
                <div className={`p-4 rounded-lg border-l-4 ${
                  getThreatLevel(results.confidence) === 'critical'
                    ? 'bg-red-900/30 border-red-500'
                    : getThreatLevel(results.confidence) === 'high'
                    ? 'bg-orange-900/30 border-orange-500'
                    : getThreatLevel(results.confidence) === 'medium'
                    ? 'bg-yellow-900/30 border-yellow-500'
                    : 'bg-green-900/30 border-green-500'
                }`}>
                  <div className="flex items-center justify-between mb-2">
                    <h4 className={`font-medium ${
                      getThreatLevelColor(getThreatLevel(results.confidence)).text
                    }`}>
                      Risk Assessment Summary
                    </h4>
                    <Badge className={`${getThreatLevelColor(getThreatLevel(results.confidence)).bg} text-white`}>
                      {getThreatLevel(results.confidence).toUpperCase()}
                    </Badge>
                  </div>
                  <p className="text-gray-300 text-sm">
                    {getThreatLevel(results.confidence) === 'critical'
                      ? 'Critical phishing risk detected. Do not interact with this URL.'
                      : getThreatLevel(results.confidence) === 'high'
                      ? 'High phishing probability. Exercise extreme caution.'
                      : getThreatLevel(results.confidence) === 'medium'
                      ? 'Medium risk detected. Verify source before proceeding.'
                      : 'Low risk detected. URL appears relatively safe.'
                    }
                  </p>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                  {/* Detected Risk Factors */}
                  <div className="bg-slate-700/50 rounded-lg p-4">
                    <h4 className="text-red-400 font-medium mb-4 flex items-center gap-2">
                      <AlertTriangle className="h-4 w-4" />
                      Detected Risk Factors ({results.risk_factors?.length || 0})
                    </h4>
                    
                    {results.risk_factors && results.risk_factors.length > 0 ? (
                      <div className="space-y-3 max-h-64 overflow-y-auto">
                        {results.risk_factors.map((factor, index) => {
                          // Categorize risk factors by severity
                          const getSeverityColor = (factor: string) => {
                            if (factor.includes('🚨') || factor.includes('❌') || factor.includes('🔓')) {
                              return 'border-red-500 bg-red-900/20'
                            } else if (factor.includes('⚠️') || factor.includes('🚩') || factor.includes('🔍')) {
                              return 'border-orange-500 bg-orange-900/20'
                            } else if (factor.includes('📏') || factor.includes('🔗') || factor.includes('📁')) {
                              return 'border-yellow-500 bg-yellow-900/20'
                            }
                            return 'border-blue-500 bg-blue-900/20'
                          }
                          
                          const getSeverityIcon = (factor: string) => {
                            if (factor.includes('🚨') || factor.includes('❌') || factor.includes('🔓')) {
                              return 'bg-red-500'
                            } else if (factor.includes('⚠️') || factor.includes('🚩') || factor.includes('🔍')) {
                              return 'bg-orange-500'
                            } else if (factor.includes('📏') || factor.includes('🔗') || factor.includes('📁')) {
                              return 'bg-yellow-500'
                            }
                            return 'bg-blue-500'
                          }
                          
                          return (
                            <div key={index} className={`p-3 rounded-lg border-l-2 ${getSeverityColor(factor)}`}>
                              <div className="flex items-start gap-3">
                                <div className={`w-2 h-2 rounded-full mt-2 ${getSeverityIcon(factor)}`} />
                                <div className="flex-1">
                                  <div className="text-gray-200 text-sm leading-relaxed">{factor}</div>
                                </div>
                              </div>
                            </div>
                          )
                        })}
                      </div>
                    ) : (
                      <div className="text-center py-8">
                        <CheckCircle className="w-12 h-12 text-green-400 mx-auto mb-3" />
                        <p className="text-green-400 font-medium mb-1">No Risk Factors Detected</p>
                        <p className="text-gray-400 text-sm">This URL appears to have a clean security profile.</p>
                      </div>
                    )}
                  </div>
                  
                  {/* Threat Intelligence & Security Metrics */}
                  <div className="space-y-4">
                    {/* Threat Intelligence */}
                    {results.threat_intelligence && (
                      <div className="bg-slate-700/50 rounded-lg p-4">
                        <h4 className="text-blue-400 font-medium mb-3 flex items-center gap-2">
                          <Target className="h-4 w-4" />
                          Threat Intelligence
                        </h4>
                        <div className="space-y-3">
                          <div className="flex justify-between items-center">
                            <span className="text-gray-400 text-sm">Overall Risk Level:</span>
                            <Badge variant={results.threat_intelligence.overall_risk_level === 'HIGH' ? "destructive" : results.threat_intelligence.overall_risk_level === 'MEDIUM' ? "secondary" : "outline"} className="text-xs">
                              {results.threat_intelligence.overall_risk_level}
                            </Badge>
                          </div>
                          <div className="flex justify-between items-center">
                            <span className="text-gray-400 text-sm">PhishTank Verified:</span>
                            <Badge variant={results.threat_intelligence.phishtank_verified ? "destructive" : "secondary"} className="text-xs">
                              {results.threat_intelligence.phishtank_verified ? 'Blacklisted' : 'Clean'}
                            </Badge>
                          </div>
                          <div className="flex justify-between items-center">
                            <span className="text-gray-400 text-sm">ML Analysis:</span>
                            <div className="text-right">
                              <div className="text-white text-sm font-medium">{results.threat_intelligence.ml_analysis_confidence}%</div>
                              <div className="text-xs text-gray-400">Confidence</div>
                            </div>
                          </div>
                        </div>
                      </div>
                    )}
                    
                    {/* Security Metrics */}
                    <div className="bg-slate-700/50 rounded-lg p-4">
                      <h4 className="text-purple-400 font-medium mb-3 flex items-center gap-2">
                        <Shield className="h-4 w-4" />
                        Security Metrics
                      </h4>
                      <div className="grid grid-cols-2 gap-3 text-center">
                        <div className="bg-slate-800/50 rounded-lg p-3">
                          <div className={`text-lg font-bold ${getThreatLevelColor(getThreatLevel(results.confidence)).text}`}>
                            {results.confidence}%
                          </div>
                          <div className="text-xs text-gray-400">Risk Score</div>
                        </div>
                        <div className="bg-slate-800/50 rounded-lg p-3">
                          <div className={`text-lg font-bold ${
                            results.risk_factors && results.risk_factors.length > 3 ? 'text-red-400' :
                            results.risk_factors && results.risk_factors.length > 1 ? 'text-orange-400' :
                            results.risk_factors && results.risk_factors.length > 0 ? 'text-yellow-400' : 'text-green-400'
                          }`}>
                            {results.risk_factors?.length || 0}
                          </div>
                          <div className="text-xs text-gray-400">Risk Factors</div>
                        </div>
                        <div className="bg-slate-800/50 rounded-lg p-3">
                          <div className={`text-lg font-bold ${
                            results.domain_info.ssl_info?.valid ? 'text-green-400' : 'text-red-400'
                          }`}>
                            {results.domain_info.ssl_info?.has_ssl ? (results.domain_info.ssl_info?.valid ? 'VALID' : 'INVALID') : 'NONE'}
                          </div>
                          <div className="text-xs text-gray-400">SSL Status</div>
                        </div>
                        <div className="bg-slate-800/50 rounded-lg p-3">
                          <div className={`text-lg font-bold ${
                            results.domain_info.dns_info?.dns_resolved ? 'text-green-400' : 'text-red-400'
                          }`}>
                            {results.domain_info.dns_info?.dns_resolved ? 'OK' : 'FAIL'}
                          </div>
                          <div className="text-xs text-gray-400">DNS Status</div>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  )
}


