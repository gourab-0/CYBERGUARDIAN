import { useState, useEffect } from "react"
import { Card, CardContent, CardHeader, CardTitle } from "../ui/card"
import { Input } from "../ui/input"
import { Button } from "../ui/button"
import { Badge } from "../ui/badge"
import { Progress } from "../ui/progress"
import { Search, Shield, AlertTriangle, CheckCircle, UserX, TrendingUp, Activity, Target, Globe } from "lucide-react"
import { PieChart, Pie, Cell, ResponsiveContainer, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, Legend } from 'recharts'
import apiService from "../../services/api"
import { useAuth } from "../../contexts/AuthContext"


interface ThreatCategory {
  detected: boolean;
  confidence: number;
  confidence_display?: string;
  severity: string;
}

interface MitreAttackTechnique {
  id: string;
  name: string;
  tactic: string;
}

interface IndicatorsOfCompromise {
  domains: string[];
  ips: string[];
  urls: string[];
  file_hashes: string[];
  email_addresses: string[];
}

interface ThreatData {
  threat_level: string;
  risk_score: number;
  threat_categories: {
    malware: ThreatCategory;
    suspicious_activity: ThreatCategory;
    botnet: ThreatCategory;
    reputation: ThreatCategory;
  };
  mitre_attack: {
    techniques: MitreAttackTechnique[];
    tactics_count: number;
  };
  indicators_of_compromise: IndicatorsOfCompromise;
  recommendations: {
    immediate_actions: string[];
    short_term: string[];
    long_term: string[];
    compliance: string[];
  };
}

interface ThreatResult {
  data: ThreatData;
  success: boolean;
  message: string;
}

export function ThreatDetection() {
  const [url, setUrl] = useState("")
  const [isScanning, setIsScanning] = useState(false)
  const [results, setResults] = useState<ThreatResult | null>(null)
  const [showThreatAlert, setShowThreatAlert] = useState(false)
  const authContext = useAuth()
  const user = authContext.user as any
  const isAuthenticated = authContext.isAuthenticated

  const handleScan = async () => {
    if (!url) return

    setIsScanning(true)
    setResults(null)
    
    try {
      const response = await apiService.scanThreat(url)
      const scanResult = response
      
      setResults(scanResult)
      
      // Show threat alert popup for all threat levels
      if (scanResult.data.risk_score > 0) {
        setShowThreatAlert(true)
      }
      
      // Store scan results via Local API if user is authenticated
      if (isAuthenticated && user && user.id) {
        try {
          const threatCount = Object.values(scanResult.data.threat_categories).filter((category: any) => (category as any).detected).length
          
          const threatAnalysis = {
            target: url,
            target_type: url.includes('.') && !url.match(/^\d+\.\d+\.\d+\.\d+$/) ? 'url' : 'ip',
            risk_score: threatCount === 0 ? 10 : Math.min(90, threatCount * 25),
            risk_level: threatCount === 0 ? 'minimal' : threatCount < 2 ? 'low' : threatCount < 4 ? 'medium' : 'high',
            threats: Object.entries(scanResult.data.threat_categories)
              .filter(([_, category]) => (category as any).detected)
              .map(([key, category]) => ({ type: key, severity: (category as any).severity || 'medium' })),
            recommendations: Object.values(scanResult.data.recommendations || {}).flat(),
            analysis_timestamp: new Date().toISOString()
          }
          
          await apiService.saveScanResult('threat', threatAnalysis)
          console.log('Threat analysis stored successfully via Local API')
          
          // Create security report via Local API
          const securityReport = {
            report_type: 'threat_summary',
            title: `Threat Analysis - ${url}`,
            content: {
              type: 'threat-scan',
              target: url,
              results: scanResult,
              summary: {
                totalThreats: threatCount,
                totalVulnerabilities: 0,
                overallScore: Math.max(0, 100 - scanResult.data.risk_score)
              }
            },
            generated_at: new Date().toISOString()
          }
          
          await apiService.saveScanResult('report', securityReport)
          console.log('Security report created successfully via Local API')
          
        } catch (error) {
          console.error('Failed to store threat analysis in local database:', error)
        }
      } else {
        console.warn('User not authenticated - scan results not saved to database')
      }
      
    } catch (error: any) {
      console.error('Threat scan failed:', error)
      alert(`Scan failed: ${error?.message || 'Unknown error occurred'}`)
    } finally {
      setIsScanning(false)
    }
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

  const getRiskScoreColor = (score: number) => {
    if (score >= 70) return 'text-red-400'
    if (score >= 40) return 'text-orange-400'
    if (score >= 20) return 'text-yellow-400'
    return 'text-green-400'
  }

  // Prepare chart data
  const threatLevelData = results ? [
    { name: 'Malware', value: results.data.threat_categories.malware.confidence, color: '#ef4444' },
    { name: 'Suspicious Activity', value: results.data.threat_categories.suspicious_activity.confidence, color: '#f97316' },
    { name: 'Network Anomaly', value: results.data.threat_categories.botnet.confidence, color: '#eab308' },
    { name: 'Reputation', value: results.data.threat_categories.reputation.confidence, color: '#22c55e' },
  ] : []

  const riskScoreData = results ? [
    { name: 'Risk Score', value: results.data.risk_score, color: getRiskScoreColor(results.data.risk_score).replace('text-', '') },
    { name: 'Safe Score', value: 100 - results.data.risk_score, color: '#22c55e' },
  ] : []

  return (
    <div className="space-y-6">
      <div className="text-center">
        <h1 className="text-3xl font-bold text-white mb-2">Threat Detection</h1>
        <p className="text-gray-400">Scan URLs and IP addresses for potential threats</p>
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
            <Shield className="h-5 w-5 text-blue-400" />
            URL/IP Scanner
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex gap-2">
            <Input
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="Enter URL or IP address to scan"
              className="bg-slate-700 border-slate-600 text-white"
            />
            <Button onClick={handleScan} disabled={isScanning || !url} className="bg-blue-600 hover:bg-blue-700">
              {isScanning ? (
                <>
                  <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-white mr-2"></div>
                  Scanning...
                </>
              ) : (
                <>
                  <Search className="h-4 w-4 mr-2" />
                  Scan
                </>
              )}
            </Button>
          </div>
        </CardContent>
      </Card>

      {results && (
        <div className="space-y-6">
          {/* High/Critical Threat Alert Popup */}
          {showThreatAlert && (
            <div className="fixed inset-0 bg-black/80 backdrop-blur-sm flex items-center justify-center z-50 animate-in fade-in duration-300">
              <div className={`backdrop-blur-xl rounded-2xl p-8 border shadow-2xl max-w-lg mx-4 animate-in zoom-in duration-300 ${
                results.data.risk_score > 85 
                  ? 'bg-red-900/95 border-red-500/50'
                  : results.data.risk_score > 70
                  ? 'bg-orange-900/95 border-orange-500/50' 
                  : results.data.risk_score > 40
                  ? 'bg-yellow-900/95 border-yellow-500/50'
                  : 'bg-blue-900/95 border-blue-500/50'
              }`}>
                <div className="text-center">
                  <div className="relative mb-6">
                    <div className={`w-20 h-20 rounded-full mx-auto flex items-center justify-center ${
                      results.data.risk_score > 85 
                        ? 'bg-red-500/20' 
                        : results.data.risk_score > 70
                        ? 'bg-orange-500/20'
                        : results.data.risk_score > 40
                        ? 'bg-yellow-500/20'
                        : 'bg-blue-500/20'
                    }`}>
                      <AlertTriangle className={`w-10 h-10 animate-pulse ${
                        results.data.risk_score > 85 
                          ? 'text-red-400' 
                          : results.data.risk_score > 70
                          ? 'text-orange-400'
                          : results.data.risk_score > 40
                          ? 'text-yellow-400'
                          : 'text-blue-400'
                      }`} />
                    </div>
                  </div>
                  
                  <h3 className={`text-2xl font-bold text-white mb-4 ${
                    results.data.risk_score > 85 
                      ? 'text-red-100' 
                      : results.data.risk_score > 70
                      ? 'text-orange-100'
                      : results.data.risk_score > 40
                      ? 'text-yellow-100'
                      : 'text-blue-100'
                  }`}>
                    {results.data.risk_score > 85 
                      ? '🚨 CRITICAL SECURITY THREAT'
                      : results.data.risk_score > 70
                      ? '⚠️ HIGH SECURITY RISK'
                      : results.data.risk_score > 40
                      ? '🟨 MEDIUM SECURITY RISK'
                      : '🔵 LOW SECURITY RISK'
                    }
                  </h3>
                  
                  <div className={`mb-6 p-4 rounded-lg ${
                    results.data.risk_score > 85 
                      ? 'bg-red-800/30' 
                      : results.data.risk_score > 70
                      ? 'bg-orange-800/30'
                      : results.data.risk_score > 40
                      ? 'bg-yellow-800/30'
                      : 'bg-blue-800/30'
                  }`}>
                    <div className={`text-4xl font-bold mb-2 ${
                      results.data.risk_score > 85 
                        ? 'text-red-300' 
                        : results.data.risk_score > 70
                        ? 'text-orange-300'
                        : results.data.risk_score > 40
                        ? 'text-yellow-300'
                        : 'text-blue-300'
                    }`}>
                      {results.data.risk_score}/100
                    </div>
                    <div className="text-gray-200 text-sm">Risk Score</div>
                  </div>
                  
                  <p className={`mb-6 ${
                    results.data.risk_score > 85 
                      ? 'text-red-200' 
                      : results.data.risk_score > 70
                      ? 'text-orange-200'
                      : results.data.risk_score > 40
                      ? 'text-yellow-200'
                      : 'text-blue-200'
                  }`}>
                    {results.data.risk_score > 85 
                      ? 'Critical security threat detected! Immediate action required to prevent potential damage.'
                      : results.data.risk_score > 70
                      ? 'High-risk security threat identified! Prompt attention recommended.'
                      : results.data.risk_score > 40
                      ? 'Medium-risk security issues found. Review and address when convenient.'
                      : 'Low-level security scan completed. Minor or no threats detected.'
                    }
                  </p>
                  
                  {/* Detected Threats Summary */}
                  <div className={`mb-6 p-3 rounded-lg text-left ${
                    results.data.risk_score > 85 
                      ? 'bg-red-800/20' 
                      : results.data.risk_score > 70
                      ? 'bg-orange-800/20'
                      : results.data.risk_score > 40
                      ? 'bg-yellow-800/20'
                      : 'bg-blue-800/20'
                  }`}>
                    <h4 className="text-white font-medium mb-2 text-center">Detected Threats:</h4>
                    <div className="space-y-1">
                      {Object.entries(results.data.threat_categories)
                        .filter(([_, category]) => category.detected)
                        .map(([key, category]) => (
                          <div key={key} className="flex justify-between items-center text-sm">
                            <span className="text-gray-300 capitalize">{key.replace('_', ' ')}:</span>
                            <Badge variant="destructive" className="text-xs">
                              {category.confidence}% confidence
                            </Badge>
                          </div>
                        ))
                      }
                      {Object.entries(results.data.threat_categories)
                        .filter(([_, category]) => category.detected).length === 0 && (
                        <div className="text-gray-300 text-sm text-center">High risk score from combined factors</div>
                      )}
                    </div>
                  </div>
                  
                  <div className="flex flex-col gap-3">
                    <Button 
                      onClick={() => setShowThreatAlert(false)} 
                      className={`px-8 py-3 rounded-xl font-semibold transition-all duration-300 shadow-lg text-white ${
                        results.data.risk_score > 85 
                          ? 'bg-red-600 hover:bg-red-700 hover:shadow-red-500/40'
                          : results.data.risk_score > 70
                          ? 'bg-orange-600 hover:bg-orange-700 hover:shadow-orange-500/40'
                          : results.data.risk_score > 40
                          ? 'bg-yellow-600 hover:bg-yellow-700 hover:shadow-yellow-500/40'
                          : 'bg-blue-600 hover:bg-blue-700 hover:shadow-blue-500/40'
                      }`}
                    >
                      Acknowledge Threat
                    </Button>
                    <button
                      onClick={() => setShowThreatAlert(false)}
                      className="text-gray-400 hover:text-white text-sm transition-colors duration-300 underline"
                    >
                      Dismiss Alert
                    </button>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Threat Level and Risk Score Overview */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <Card className={`bg-slate-800/50 border-2 ${getThreatLevelColor(results.data.threat_level).border}`}>
              <CardHeader>
                <CardTitle className="text-white flex items-center gap-2">
                  <Target className={`h-5 w-5 ${getThreatLevelColor(results.data.threat_level).text}`} />
                  Threat Level Analysis
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="text-center mb-4">
                  <div className={`text-4xl font-bold ${getThreatLevelColor(results.data.threat_level).text} mb-2 uppercase`}>
                    {results.data.threat_level}
                  </div>
                  <Badge className={`${getThreatLevelColor(results.data.threat_level).bg} text-white px-4 py-1 text-sm`}>
                    Security Status
                  </Badge>
                </div>
                <div className="h-64">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={threatLevelData}
                        cx="50%"
                        cy="50%"
                        innerRadius={60}
                        outerRadius={100}
                        dataKey="value"
                      >
                        {threatLevelData.map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip 
                        contentStyle={{ backgroundColor: '#1e293b', border: '1px solid #475569', borderRadius: '8px' }}
                        formatter={(value) => [`${value}%`, 'Threat Level']}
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
                  <Activity className={`h-5 w-5 ${getRiskScoreColor(results.data.risk_score)}`} />
                  Risk Score Analysis
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="text-center mb-4">
                  <div className={`text-4xl font-bold ${getRiskScoreColor(results.data.risk_score)} mb-2`}>
                    {results.data.risk_score}/100
                  </div>
                  <div className="text-gray-400 text-sm">Security Risk Assessment</div>
                </div>
                <div className="mb-4">
                  <Progress 
                    value={results.data.risk_score} 
                    className="h-3"
                  />
                  <div className="flex justify-between text-xs text-gray-400 mt-1">
                    <span>0</span>
                    <span>Low Risk</span>
                    <span>Medium</span>
                    <span>High</span>
                    <span>100</span>
                  </div>
                </div>
                <div className="h-48">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={[{name: 'Current Risk', value: results.data.risk_score, safe: 100 - results.data.risk_score}]}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                      <XAxis dataKey="name" axisLine={false} tickLine={false} tick={{ fill: '#9ca3af', fontSize: 12 }} />
                      <YAxis hide />
                      <Tooltip 
                        contentStyle={{ backgroundColor: '#1e293b', border: '1px solid #475569', borderRadius: '8px' }}
                      />
                      <Bar dataKey="value" fill={results.data.risk_score >= 70 ? '#ef4444' : results.data.risk_score >= 40 ? '#f97316' : results.data.risk_score >= 20 ? '#eab308' : '#22c55e'} radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Threat Categories */}
          <Card className="bg-slate-800/50 border-slate-700">
            <CardHeader>
              <CardTitle className="text-white flex items-center gap-2">
                <Shield className="h-5 w-5 text-blue-400" />
                Threat Categories
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
                {Object.entries(results.data.threat_categories).map(([key, category]) => (
                  <div key={key} className="bg-slate-700/50 rounded-lg p-4">
                    <h4 className="text-gray-300 font-medium capitalize mb-2">{key.replace("_", " ")}</h4>
                    <div className="text-2xl font-bold text-white mb-2">
                      {category.confidence}%
                    </div>
                    <Badge variant={category.detected ? "destructive" : "default"} className="w-full justify-center">
                      {category.detected ? "DETECTED" : "CLEAN"}
                    </Badge>
                    {category.severity && category.severity !== 'None' && (
                      <div className="text-xs text-gray-400 mt-1 text-center">
                        Severity: {category.severity}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>

          {/* Indicators of Compromise (IOCs) */}
          <Card className="bg-slate-800/50 border-slate-700">
            <CardHeader>
              <CardTitle className="text-white flex items-center gap-2">
                <Target className="h-5 w-5 text-orange-400" />
                Indicators of Compromise (IOCs)
                <Badge variant="secondary" className="ml-2">
                  {Object.values(results.data.indicators_of_compromise).reduce((sum, arr) => sum + arr.length, 0)} Total
                </Badge>
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {/* Domains */}
                {results.data.indicators_of_compromise.domains.length > 0 && (
                  <div className="bg-slate-700/50 rounded-lg p-4">
                    <h4 className="text-blue-400 font-medium mb-2 flex items-center gap-2">
                      <Globe className="h-4 w-4" />
                      Domains ({results.data.indicators_of_compromise.domains.length})
                    </h4>
                    <div className="space-y-1 max-h-32 overflow-y-auto">
                      {results.data.indicators_of_compromise.domains.map((domain, index) => (
                        <div key={index} className="text-gray-300 text-sm bg-slate-800/50 rounded px-2 py-1 font-mono">
                          {domain}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                
                {/* IP Addresses */}
                {results.data.indicators_of_compromise.ips.length > 0 && (
                  <div className="bg-slate-700/50 rounded-lg p-4">
                    <h4 className="text-green-400 font-medium mb-2 flex items-center gap-2">
                      <Activity className="h-4 w-4" />
                      IP Addresses ({results.data.indicators_of_compromise.ips.length})
                    </h4>
                    <div className="space-y-1 max-h-32 overflow-y-auto">
                      {results.data.indicators_of_compromise.ips.map((ip, index) => (
                        <div key={index} className="text-gray-300 text-sm bg-slate-800/50 rounded px-2 py-1 font-mono">
                          {ip}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                
                {/* URLs */}
                {results.data.indicators_of_compromise.urls.length > 0 && (
                  <div className="bg-slate-700/50 rounded-lg p-4">
                    <h4 className="text-purple-400 font-medium mb-2 flex items-center gap-2">
                      <Shield className="h-4 w-4" />
                      URLs ({results.data.indicators_of_compromise.urls.length})
                    </h4>
                    <div className="space-y-1 max-h-32 overflow-y-auto">
                      {results.data.indicators_of_compromise.urls.map((url, index) => (
                        <div key={index} className="text-gray-300 text-sm bg-slate-800/50 rounded px-2 py-1 font-mono break-all">
                          {url}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                
                {/* Email Addresses */}
                {results.data.indicators_of_compromise.email_addresses.length > 0 && (
                  <div className="bg-slate-700/50 rounded-lg p-4">
                    <h4 className="text-red-400 font-medium mb-2 flex items-center gap-2">
                      <AlertTriangle className="h-4 w-4" />
                      Email Addresses ({results.data.indicators_of_compromise.email_addresses.length})
                    </h4>
                    <div className="space-y-1 max-h-32 overflow-y-auto">
                      {results.data.indicators_of_compromise.email_addresses.map((email, index) => (
                        <div key={index} className="text-gray-300 text-sm bg-slate-800/50 rounded px-2 py-1 font-mono">
                          {email}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                
                {/* File Hashes */}
                {results.data.indicators_of_compromise.file_hashes.length > 0 && (
                  <div className="bg-slate-700/50 rounded-lg p-4">
                    <h4 className="text-yellow-400 font-medium mb-2 flex items-center gap-2">
                      <CheckCircle className="h-4 w-4" />
                      File Hashes ({results.data.indicators_of_compromise.file_hashes.length})
                    </h4>
                    <div className="space-y-1 max-h-32 overflow-y-auto">
                      {results.data.indicators_of_compromise.file_hashes.map((hash, index) => (
                        <div key={index} className="text-gray-300 text-sm bg-slate-800/50 rounded px-2 py-1 font-mono break-all">
                          {hash}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                
                {/* No IOCs Found */}
                {Object.values(results.data.indicators_of_compromise).every(arr => arr.length === 0) && (
                  <div className="col-span-full bg-green-900/20 border border-green-500/30 rounded-lg p-4 text-center">
                    <CheckCircle className="h-8 w-8 text-green-400 mx-auto mb-2" />
                    <h4 className="text-green-400 font-medium mb-1">No Malicious Indicators Found</h4>
                    <p className="text-green-300 text-sm">No suspicious domains, IPs, URLs, emails, or file hashes detected.</p>
                  </div>
                )}
              </div>
            </CardContent>
          </Card>

          {/* MITRE ATT&CK Framework */}
          {results.data.mitre_attack.techniques.length > 0 && (
            <Card className="bg-slate-800/50 border-slate-700">
              <CardHeader>
                <CardTitle className="text-white flex items-center gap-2">
                  <Target className="h-5 w-5 text-red-400" />
                  MITRE ATT&CK Framework
                  <Badge variant="destructive" className="ml-2">
                    {results.data.mitre_attack.techniques.length} Techniques
                  </Badge>
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {results.data.mitre_attack.techniques.map((technique, index) => (
                    <div key={index} className="bg-slate-700/50 rounded-lg p-4 border border-red-500/30">
                      <div className="flex items-center justify-between mb-2">
                        <Badge variant="outline" className="text-red-400 border-red-500">
                          {technique.id}
                        </Badge>
                        <Badge variant="secondary" className="text-xs">
                          {technique.tactic}
                        </Badge>
                      </div>
                      <h4 className="text-white font-medium text-sm">{technique.name}</h4>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          )}

          {/* Recommendations */}
          <Card className="bg-slate-800/50 border-slate-700">
            <CardHeader>
              <CardTitle className="text-white flex items-center gap-2">
                <AlertTriangle className="h-5 w-5 text-yellow-400" />
                Security Recommendations
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {results.data.recommendations.immediate_actions && results.data.recommendations.immediate_actions.length > 0 && (
                  <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4">
                    <h5 className="text-red-400 font-medium text-sm mb-2 flex items-center gap-2">
                      🚨 Immediate Actions Required
                    </h5>
                    <ul className="space-y-1 ml-4">
                      {results.data.recommendations.immediate_actions.map((action, index) => (
                        <li key={index} className="text-red-300 text-sm">• {action}</li>
                      ))}
                    </ul>
                  </div>
                )}
                {results.data.recommendations.short_term && results.data.recommendations.short_term.length > 0 && (
                  <div className="bg-yellow-900/20 border border-yellow-500/30 rounded-lg p-4">
                    <h5 className="text-yellow-400 font-medium text-sm mb-2 flex items-center gap-2">
                      ⚠️ Short Term Actions
                    </h5>
                    <ul className="space-y-1 ml-4">
                      {results.data.recommendations.short_term.map((action, index) => (
                        <li key={index} className="text-yellow-300 text-sm">• {action}</li>
                      ))}
                    </ul>
                  </div>
                )}
                {results.data.recommendations.long_term && results.data.recommendations.long_term.length > 0 && (
                  <div className="bg-blue-900/20 border border-blue-500/30 rounded-lg p-4">
                    <h5 className="text-blue-400 font-medium text-sm mb-2 flex items-center gap-2">
                      📋 Long Term Improvements
                    </h5>
                    <ul className="space-y-1 ml-4">
                      {results.data.recommendations.long_term.map((action, index) => (
                        <li key={index} className="text-blue-300 text-sm">• {action}</li>
                      ))}
                    </ul>
                  </div>
                )}
                {results.data.recommendations.compliance && results.data.recommendations.compliance.length > 0 && (
                  <div className="bg-green-900/20 border border-green-500/30 rounded-lg p-4">
                    <h5 className="text-green-400 font-medium text-sm mb-2 flex items-center gap-2">
                      ✅ Compliance & Documentation
                    </h5>
                    <ul className="space-y-1 ml-4">
                      {results.data.recommendations.compliance.map((action, index) => (
                        <li key={index} className="text-green-300 text-sm">• {action}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  )
}


