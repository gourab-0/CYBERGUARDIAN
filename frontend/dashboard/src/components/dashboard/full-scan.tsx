
import { useState } from "react"
import { Button } from "../ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "../ui/card"
import { Input } from "../ui/input"
import { Label } from "../ui/label"
import { Badge } from "../ui/badge"
import { Progress } from "../ui/progress"
import { Shield, AlertTriangle, Search, Globe, Play, CheckCircle, XCircle, Eye } from "lucide-react"
import apiService from "../../services/api"
import ComprehensiveScanResults from "../ComprehensiveScanResults"

// Helper function to generate UUID
function generateUUID() {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function(c) {
    var r = Math.random() * 16 | 0, v = c == 'x' ? r : (r & 0x3 | 0x8);
    return v.toString(16);
  });
}

interface ScanResult {
  category: string
  status: "running" | "completed" | "failed"
  data?: any
  error?: string
  summary: {
    vulnerabilities: number
    threats: number
    issues: string[]
    score?: number
  }
}

export function FullScan() {
  const [targetUrl, setTargetUrl] = useState("")
  const [isScanning, setIsScanning] = useState(false)
  const [scanProgress, setScanProgress] = useState(0)
  const [scanResults, setScanResults] = useState<ScanResult[]>([])
  const [comprehensiveResults, setComprehensiveResults] = useState(null)
  const [showComprehensiveResults, setShowComprehensiveResults] = useState(false)

  const scanCategories = [
    { id: "threat-detection", name: "Threat Detection", icon: Shield },
    { id: "phishing-detection", name: "Phishing Detection", icon: AlertTriangle },
    { id: "vulnerability-scan", name: "Vulnerability Scan", icon: Search },
    { id: "comprehensive-scan", name: "Comprehensive Analysis", icon: Eye },
  ]

  const startComprehensiveScan = async () => {
    if (!targetUrl) return

    setIsScanning(true)
    setScanProgress(0)
    setScanResults([])
    setComprehensiveResults(null)

    try {
      setScanProgress(20)
      const response = await apiService.comprehensiveScan(targetUrl)
      
      if (response.success) {
        setComprehensiveResults(response.data)
        setShowComprehensiveResults(true)
        setScanProgress(100)
        
        // Convert comprehensive results to scan results format for display
        const results: ScanResult[] = [
          {
            category: "Comprehensive Analysis",
            status: "completed",
            data: response.data,
            summary: {
              vulnerabilities: 0,
              threats: response.data.summary?.threat_score || 0,
              issues: response.data.summary?.risk_indicators || [],
              score: 100 - (response.data.summary?.threat_score || 0)
            }
          }
        ]
        setScanResults(results)
        
        // Store via Local API
        try {
          const securityReport = {
            report_type: 'comprehensive_analysis',
            title: `Comprehensive Security Analysis - ${targetUrl}`,
            content: {
              type: 'comprehensive-scan',
              target: targetUrl,
              results: response.data,
              summary: response.data.summary
            }
          }
          
          await apiService.saveScanResult('report', securityReport)
          console.log('Comprehensive report stored successfully via Local API')
        } catch (error) {
          console.error('Failed to store comprehensive scan results:', error)
        }
      }
    } catch (error: any) {
      console.error('Comprehensive scan error:', error)
      const results: ScanResult[] = [
        {
          category: "Comprehensive Analysis",
          status: "failed",
          error: error?.message || 'Unknown error',
          summary: { vulnerabilities: 0, threats: 0, issues: ["Scan failed"] }
        }
      ]
      setScanResults(results)
    } finally {
      setIsScanning(false)
    }
  }

  const startFullScan = async () => {
    if (!targetUrl) return

    setIsScanning(true)
    setScanProgress(0)
    setScanResults([])

    const results: ScanResult[] = [
      {
        category: "Phishing Detection",
        status: "running",
        summary: { vulnerabilities: 0, threats: 0, issues: [] }
      },
      {
        category: "Threat Detection", 
        status: "running",
        summary: { vulnerabilities: 0, threats: 0, issues: [] }
      },
      {
        category: "Vulnerability Scan",
        status: "running", 
        summary: { vulnerabilities: 0, threats: 0, issues: [] }
      }
    ]
    
    setScanResults(results)
    setScanProgress(10)

    try {
      // 1. Phishing Detection
      try {
        const phishingResponse = await apiService.scanPhishing(targetUrl)
        const phishingData = phishingResponse.data
        
        results[0] = {
          category: "Phishing Detection",
          status: "completed",
          data: phishingData,
          summary: {
            vulnerabilities: 0,
            threats: phishingData.is_phishing ? 1 : 0,
            issues: phishingData.is_phishing ? [`Phishing detected with ${Math.round(phishingData.confidence)}% confidence`] : [],
            score: Math.round(phishingData.confidence)
          }
        }
      } catch (error: any) {
        results[0] = {
          category: "Phishing Detection",
          status: "failed",
          error: error?.message || 'Unknown error',
          summary: { vulnerabilities: 0, threats: 0, issues: ["Scan failed"] }
        }
      }
      
      setScanResults([...results])
      setScanProgress(40)

      // 2. Threat Detection
      try {
        const threatResponse = await apiService.scanThreat(targetUrl)
        const threatData = threatResponse.data
        
        const threatCount = Object.values(threatData.threat_categories).filter((category: any) => category.detected).length
        const threatIssues = Object.entries(threatData.threat_categories)
          .filter(([_, category]: [string, any]) => category.detected)
          .map(([key, category]) => `${key.replace('_', ' ').replace(/\b\w/g, l => l.toUpperCase())} (${(category as any).confidence}%)`)
        
        results[1] = {
          category: "Threat Detection",
          status: "completed", 
          data: threatData,
          summary: {
            vulnerabilities: 0,
            threats: threatCount,
            issues: threatIssues.length > 0 ? threatIssues : ["No threats detected"],
            score: threatCount === 0 ? 0 : Math.min(100, threatCount * 25)
          }
        }
      } catch (error: any) {
        results[1] = {
          category: "Threat Detection",
          status: "failed",
          error: error?.message || 'Unknown error',
          summary: { vulnerabilities: 0, threats: 0, issues: ["Scan failed"] }
        }
      }
      
      setScanResults([...results])
      setScanProgress(70)

      // 3. Vulnerability Scan (with all tools)
      try {
        const vulnResponse = await apiService.scanVulnerability(targetUrl, {
          tools: ['xss-detector', 'sql-injection', 'security-headers', 'owasp-zap', 'nikto']
        })
        const vulnData = vulnResponse.data
        
        // Poll for completion if scan is running
        let finalVulnData = vulnData
        if (vulnData.status === 'running') {
          finalVulnData = await apiService.pollScanResult(vulnData.scan_id)
        }
        
        const vulnIssues = finalVulnData.vulnerabilities?.map((v: any) => `${v.severity.toUpperCase()}: ${v.title}`) || []
        
        results[2] = {
          category: "Vulnerability Scan",
          status: "completed",
          data: finalVulnData,
          summary: {
            vulnerabilities: finalVulnData.total_vulnerabilities || 0,
            threats: 0,
            issues: vulnIssues.length > 0 ? vulnIssues : ["No vulnerabilities found"],
            score: calculateSecurityScore(finalVulnData)
          }
        }
      } catch (error: any) {
        results[2] = {
          category: "Vulnerability Scan", 
          status: "failed",
          error: error?.message || 'Unknown error',
          summary: { vulnerabilities: 0, threats: 0, issues: ["Scan failed"] }
        }
      }
      
      setScanResults([...results])
      setScanProgress(100)
      
      // Store completed scan results via Local API
      try {
        const scanSummary = {
          totalThreats: results.reduce((sum, r) => sum + r.summary.threats, 0),
          totalVulnerabilities: results.reduce((sum, r) => sum + r.summary.vulnerabilities, 0),
          overallScore: Math.round(results.reduce((sum, r) => sum + (r.summary.score || 0), 0) / results.length)
        }
        
        // Create comprehensive security report via Local API
        const securityReport = {
          report_type: 'compliance_report',
          title: `Full Security Scan - ${targetUrl}`,
          content: {
            type: 'full-scan',
            target: targetUrl,
            categories: ['Phishing Detection', 'Threat Detection', 'Vulnerability Scan'],
            results: results,
            summary: scanSummary
          }
        }
        
        await apiService.saveScanResult('report', securityReport)
        
        // Also create individual scan records if they found issues
        for (const result of results) {
          if (result.category === 'Phishing Detection' && result.summary.threats > 0) {
            await apiService.saveScanResult('phishing', {
              url: targetUrl,
              is_phishing: true,
              confidence: 0.8,
              features: result.data || {}
            })
          } else if (result.category === 'Threat Detection' && result.summary.threats > 0) {
            const threatData = result.data
            await apiService.saveScanResult('threat', {
              target: targetUrl,
              target_type: targetUrl.includes('.') && !targetUrl.match(/^\d+\.\d+\.\d+\.\d+$/) ? 'url' : 'ip',
              risk_score: threatData.risk_score || Math.min(90, result.summary.threats * 25),
              risk_level: threatData.threat_level || (result.summary.threats < 2 ? 'low' : result.summary.threats < 4 ? 'medium' : 'high'),
              threats: Object.entries(threatData.threat_categories || {})
                .filter(([_, category]: [string, any]) => category.detected)
                .map(([key, category]) => ({ type: key, severity: (category as any).severity || 'medium' })),
              recommendations: Object.values(threatData.recommendations || {}).flat()
            })
          } else if (result.category === 'Vulnerability Scan' && result.summary.vulnerabilities > 0) {
            await apiService.saveScanResult('vulnerability', {
              scan_id: generateUUID(),
              target_url: targetUrl,
              scan_types: ['xss-detector', 'sql-injection', 'security-headers', 'owasp-zap', 'nikto'],
              status: 'completed',
              total_vulnerabilities: result.summary.vulnerabilities || 0,
              critical_count: result.data?.critical || 0,
              high_count: result.data?.high || 0,
              medium_count: result.data?.medium || 0,
              low_count: result.data?.low || 0,
              results: result.data || {},
              completed_at: new Date().toISOString()
            })
          }
        }
        console.log('Full scan results stored successfully via Local API')
      } catch (error) {
        console.error('Failed to store full scan results via Local API:', error)
      }
      
    } catch (error) {
      console.error('Full scan error:', error)
    } finally {
      setIsScanning(false)
    }
  }
  
  // Helper functions for score-based color coding
  const getPhishingScoreColor = (score: number) => {
    if (score >= 80) return "destructive" // Critical confidence phishing = red
    if (score >= 60) return "secondary" // High confidence = yellow
    if (score >= 30) return "outline" // Medium confidence = orange
    if (score >= 20) return "outline" // Low confidence = green
    return "default" // Very low/no phishing = blue
  }

  const getThreatScoreColor = (score: number) => {
    if (score >= 80) return "destructive" // Critical threat score = red
    if (score >= 60) return "secondary" // High threat score = yellow
    if (score >= 30) return "outline" // Medium threat score = orange
    if (score >= 20) return "outline" // Low threat score = green
    return "default" // Very low/no threats = blue
  }

  const getVulnerabilityScoreColor = (score: number) => {
    // Use vulnerability scanner grade-based colors
    if (score >= 90) return "default" // A+ grade = green
    if (score >= 80) return "default" // A grade = green
    if (score >= 70) return "secondary" // B grade = yellow
    if (score >= 60) return "outline" // C grade = orange
    if (score >= 50) return "destructive" // D grade = red
    return "destructive" // F grade = red
  }

  const calculateSecurityScore = (results: any) => {
    if (!results) return 100
    
    // Ensure all values are numbers and handle undefined/null cases
    const critical = Number(results.critical) || 0
    const high = Number(results.high) || 0
    const medium = Number(results.medium) || 0
    const low = Number(results.low) || 0
    const totalVulns = critical + high + medium + low
    
    if (totalVulns === 0) return 100
    
    const weightedScore = (critical * 25) + (high * 15) + (medium * 8) + (low * 3)
    const securityScore = Math.max(0, 100 - Math.min(weightedScore, 100))
    
    // Ensure we return a valid number
    return isNaN(securityScore) ? 0 : Math.round(securityScore)
  }


  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">Full Security Scan</h1>
          <p className="text-muted-foreground">Comprehensive security analysis across all three detection categories</p>
        </div>
      </div>

      {/* Target Input */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Globe className="h-5 w-5" />
            Target Configuration
          </CardTitle>
          <CardDescription>Enter the URL or IP address you want to scan</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="target-url">Target URL/IP</Label>
            <Input
              id="target-url"
              placeholder="Enter target URL or IP address"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
            />
          </div>
        </CardContent>
      </Card>

      {/* Scan Categories Overview */}
      <Card>
        <CardHeader>
          <CardTitle>Scan Categories</CardTitle>
          <CardDescription>This scan will analyze your target across all security categories</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
            {scanCategories.map((category) => (
              <div key={category.id} className="flex items-center gap-3 p-4 border rounded-lg">
                <category.icon className="h-6 w-6 text-primary" />
                <div>
                  <h4 className="font-medium">{category.name}</h4>
                  <p className="text-sm text-muted-foreground">
                    {category.id === "threat-detection" && "Detect malicious activities and threats"}
                    {category.id === "phishing-detection" && "Identify phishing attempts and scams"}
                    {category.id === "vulnerability-scan" && "Find security vulnerabilities and weaknesses"}
                    {category.id === "comprehensive-scan" && "Complete WHOIS, DNS, SSL, and threat analysis"}
                  </p>
                </div>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <Button onClick={startFullScan} disabled={!targetUrl || isScanning} size="lg">
              <Play className="h-4 w-4 mr-2" />
              {isScanning ? "Scanning All Categories..." : "Start Full Security Scan"}
            </Button>
            <Button onClick={startComprehensiveScan} disabled={!targetUrl || isScanning} size="lg" variant="outline">
              <Eye className="h-4 w-4 mr-2" />
              {isScanning ? "Comprehensive Scanning..." : "Start Comprehensive Analysis"}
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Scan Progress */}
      {isScanning && (
        <Card>
          <CardHeader>
            <CardTitle>Scan Progress</CardTitle>
          </CardHeader>
          <CardContent>
            <Progress value={scanProgress} className="mb-2" />
            <p className="text-sm text-muted-foreground">{Math.round(scanProgress)}% complete</p>
          </CardContent>
        </Card>
      )}

      {/* Overall Summary */}
      {scanResults.length > 0 && scanResults.every(r => r.status !== 'running') && (
        <Card>
          <CardHeader>
            <CardTitle>Security Summary</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="text-center p-4 border rounded-lg">
                <div className="text-2xl font-bold text-destructive">
                  {scanResults.reduce((sum, r) => sum + r.summary.vulnerabilities, 0)}
                </div>
                <div className="text-sm text-muted-foreground">Total Vulnerabilities</div>
              </div>
              <div className="text-center p-4 border rounded-lg">
                <div className="text-2xl font-bold text-orange-600">
                  {scanResults.reduce((sum, r) => sum + r.summary.threats, 0)}
                </div>
                <div className="text-sm text-muted-foreground">Total Threats</div>
              </div>
              <div className="text-center p-4 border rounded-lg">
                <div className="text-2xl font-bold text-primary">
                  {Math.round(scanResults.reduce((sum, r) => sum + (r.summary.score || 0), 0) / scanResults.filter(r => r.summary.score !== undefined).length) || 0}
                </div>
                <div className="text-sm text-muted-foreground">Average Score</div>
              </div>
            </div>
          </CardContent>
        </Card>
      )}
      
      {/* Detailed Results */}
      {scanResults.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Detailed Results</CardTitle>
            <CardDescription>Results from all security categories</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {scanResults.map((result, index) => (
                <div key={index} className="border rounded-lg p-4">
                  <div className="flex items-center justify-between mb-2">
                    <div className="flex items-center gap-2">
                      <h4 className="font-medium">{result.category}</h4>
                      {result.status === "completed" ? (
                        <CheckCircle className="h-4 w-4 text-green-500" />
                      ) : result.status === "failed" ? (
                        <XCircle className="h-4 w-4 text-red-500" />
                      ) : (
                        <div className="h-4 w-4 animate-spin rounded-full border-2 border-primary border-t-transparent" />
                      )}
                    </div>
                    <div className="flex gap-2">
                      <Badge variant="destructive">{result.summary.vulnerabilities} vulnerabilities</Badge>
                      <Badge variant="secondary">{result.summary.threats} threats</Badge>
                      {result.summary.score !== undefined && (
                        <Badge variant={
                          result.category === "Phishing Detection" ? getPhishingScoreColor(result.summary.score) :
                          result.category === "Threat Detection" ? getThreatScoreColor(result.summary.score) :
                          result.category === "Vulnerability Scan" ? getVulnerabilityScoreColor(result.summary.score) :
                          "default"
                        }>
                          Score: {result.summary.score}/100
                        </Badge>
                      )}
                    </div>
                  </div>
                  <div className="space-y-1">
                    {(result.summary.issues && Array.isArray(result.summary.issues) ? result.summary.issues : []).map((issue, issueIndex) => (
                      <p key={issueIndex} className="text-sm text-muted-foreground">
                        • {issue}
                      </p>
                    ))}
                    {result.status === 'failed' && result.error && (
                      <p className="text-sm text-red-500 mt-2">Error: {result.error}</p>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}
      
      {/* Comprehensive Scan Results Modal */}
      <ComprehensiveScanResults 
        results={comprehensiveResults}
        isVisible={showComprehensiveResults}
        onClose={() => setShowComprehensiveResults(false)}
      />
    </div>
  )
}


