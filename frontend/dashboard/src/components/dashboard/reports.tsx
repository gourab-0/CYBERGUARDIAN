
import { useState, useEffect } from "react"
import { Button } from "../ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "../ui/card"
import { Badge } from "../ui/badge"
import { FileText, Download, Calendar, Globe, Shield, AlertTriangle, Filter } from "lucide-react"
import apiService from "../../services/api"

// ... (SecurityReport interface)

export function Reports() {
  const [reports, setReports] = useState<SecurityReport[]>([])
  const [loading, setLoading] = useState(true)
  
  useEffect(() => {
    loadReports()
  }, [])
  
  const loadReports = async () => {
    try {
      console.log('Loading reports from Local API...')
      const response = await apiService.getSecurityReports()
      
      if (!response.success) {
        console.error('API error loading reports:', response.message)
        setReports([])
        return
      }
      
      const data = response.data || []
      console.log('Reports loaded from Local API:', data.length)
      
      // Transform API data to match our interface
      const transformedReports = data.map((report: any) => {
        // Handle content if it's a string (from SQLite) or already an object
        let content = report.content
        if (typeof content === 'string') {
          try {
            content = JSON.parse(content)
          } catch (e) {
            console.error('Failed to parse report content:', e)
            content = {}
          }
        }

        return {
          id: report.id || report.report_id,
          target: content?.target || report.title?.split(' - ')[1] || 'Unknown',
          date: report.generated_at || report.created_at,
          type: content?.type || report.report_type,
          categories: content?.categories || [report.title],
          results: content?.results,
          status: 'completed' as const,
          summary: content?.summary,
          vulnerabilities: content?.vulnerabilities || {
            critical: content?.results?.critical || 0,
            high: content?.results?.high || 0,
            medium: content?.results?.medium || 0,
            low: content?.results?.low || 0
          }
        }
      })
      
      setReports(transformedReports)
    } catch (error) {
      console.error('Failed to load reports from API:', error)
      setReports([])
    } finally {
      setLoading(false)
    }
  }

  const exportReport = async (reportId: string, format: "json") => {
    const report = reports.find(r => r.id === reportId)
    if (!report) return
    
    if (format === 'json') {
      const dataStr = JSON.stringify(report, null, 2)
      const dataBlob = new Blob([dataStr], {type: 'application/json'})
      const url = URL.createObjectURL(dataBlob)
      const link = document.createElement('a')
      link.href = url
      link.download = `${report.target.replace(/[^a-zA-Z0-9]/g, '-')}-report.json`
      link.click()
      URL.revokeObjectURL(url)
    }
  }

  const getStatusColor = (status: string) => {
    switch (status) {
      case "completed":
        return "bg-green-500"
      case "failed":
        return "bg-red-500"
      case "partial":
        return "bg-yellow-500"
      default:
        return "bg-gray-500"
    }
  }

  const getTotalVulnerabilities = (report: SecurityReport) => {
    if (report.vulnerabilities) {
      return report.vulnerabilities.critical + report.vulnerabilities.high + report.vulnerabilities.medium + report.vulnerabilities.low
    }
    return report.summary?.totalVulnerabilities || 0
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">Security Reports</h1>
          <p className="text-muted-foreground">View and manage security scan reports from completed scans</p>
        </div>
        <Button variant="outline">
          <Filter className="h-4 w-4 mr-2" />
          Filter Reports
        </Button>
      </div>

      <div className="grid gap-6">
        {reports.length === 0 ? (
          <Card>
            <CardContent className="flex flex-col items-center justify-center py-16">
              <div className="w-16 h-16 rounded-full bg-slate-100 dark:bg-slate-800 flex items-center justify-center mb-4">
                <FileText className="w-8 h-8 text-slate-400" />
              </div>
              <h3 className="text-lg font-semibold text-slate-900 dark:text-slate-100 mb-2">No Reports Available</h3>
              <p className="text-slate-600 dark:text-slate-400 text-center max-w-md">
                Complete security scans to generate reports. Reports will appear here once scans are finished.
              </p>
            </CardContent>
          </Card>
        ) : (
          reports.map((report) => (
            <Card key={report.id} className="hover:shadow-lg transition-shadow">
              <CardHeader>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <div className={`w-3 h-3 rounded-full ${getStatusColor(report.status)}`} />
                    <div>
                      <CardTitle className="flex items-center gap-2">
                        <Globe className="h-4 w-4" />
                        {report.target}
                      </CardTitle>
                      <CardDescription className="flex items-center gap-2 mt-1">
                        <Calendar className="h-3 w-3" />
                        {new Date(report.date).toLocaleDateString()}
                        <span className="mx-2">•</span>
                        Report ID: {report.id}
                      </CardDescription>
                    </div>
                  </div>
                  <Badge variant={report.status === "completed" ? "default" : "secondary"}>{report.status}</Badge>
                </div>
              </CardHeader>
              <CardContent className="space-y-4">
                {/* Scan Categories */}
                <div>
                  <h4 className="text-sm font-medium mb-2 flex items-center gap-2">
                    <Shield className="h-4 w-4" />
                    Scan Categories
                  </h4>
                  <div className="flex flex-wrap gap-2">
                    {(report.categories || [report.type]).map((category, index) => (
                      <Badge key={index} variant="outline">
                        {category}
                      </Badge>
                    ))}
                  </div>
                </div>

                {/* Summary */}
                <div>
                  <h4 className="text-sm font-medium mb-2 flex items-center gap-2">
                    <AlertTriangle className="h-4 w-4" />
                    Security Summary ({getTotalVulnerabilities(report)} total issues)
                  </h4>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    {report.vulnerabilities ? (
                      <>
                        <div className="text-center p-3 bg-red-50 dark:bg-red-950/20 rounded-lg">
                          <div className="text-2xl font-bold text-red-600">{report.vulnerabilities.critical}</div>
                          <div className="text-xs text-red-600">Critical</div>
                        </div>
                        <div className="text-center p-3 bg-orange-50 dark:bg-orange-950/20 rounded-lg">
                          <div className="text-2xl font-bold text-orange-600">{report.vulnerabilities.high}</div>
                          <div className="text-xs text-orange-600">High</div>
                        </div>
                        <div className="text-center p-3 bg-yellow-50 dark:bg-yellow-950/20 rounded-lg">
                          <div className="text-2xl font-bold text-yellow-600">{report.vulnerabilities.medium}</div>
                          <div className="text-xs text-yellow-600">Medium</div>
                        </div>
                        <div className="text-center p-3 bg-blue-50 dark:bg-blue-950/20 rounded-lg">
                          <div className="text-2xl font-bold text-blue-600">{report.vulnerabilities.low}</div>
                          <div className="text-xs text-blue-600">Low</div>
                        </div>
                      </>
                    ) : report.summary ? (
                      <>
                        <div className="text-center p-3 bg-orange-50 dark:bg-orange-950/20 rounded-lg">
                          <div className="text-2xl font-bold text-orange-600">{report.summary.totalThreats}</div>
                          <div className="text-xs text-orange-600">Threats</div>
                        </div>
                        <div className="text-center p-3 bg-red-50 dark:bg-red-950/20 rounded-lg">
                          <div className="text-2xl font-bold text-red-600">{report.summary.totalVulnerabilities}</div>
                          <div className="text-xs text-red-600">Vulnerabilities</div>
                        </div>
                        <div className="text-center p-3 bg-green-50 dark:bg-green-950/20 rounded-lg">
                          <div className="text-2xl font-bold text-green-600">{report.summary.overallScore}</div>
                          <div className="text-xs text-green-600">Security Score</div>
                        </div>
                        <div className="text-center p-3 bg-blue-50 dark:bg-blue-950/20 rounded-lg">
                          <div className="text-2xl font-bold text-blue-600">{report.categories?.length || 1}</div>
                          <div className="text-xs text-blue-600">Categories</div>
                        </div>
                      </>
                    ) : (
                      <div className="col-span-4 text-center text-muted-foreground">
                        No detailed summary available
                      </div>
                    )}
                  </div>
                </div>

                {/* Export Options */}
                <div className="flex items-center justify-between pt-4 border-t">
                  <div className="flex items-center gap-2 text-sm text-muted-foreground">
                    <FileText className="h-4 w-4" />
                    Export Options
                  </div>
                  <div className="flex gap-2">
                    <Button variant="outline" size="sm" onClick={() => exportReport(report.id, "json")}>
                      <Download className="h-3 w-3 mr-1" />
                      Export JSON
                    </Button>
                  </div>
                </div>
              </CardContent>
            </Card>
          ))
        )}
      </div>
    </div>
  )
}


