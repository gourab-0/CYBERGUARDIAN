// \"use client\" - removed for React app

import { Globe, MapPin, AlertCircle, TrendingUp, Eye, Filter } from "lucide-react"
import { Card, CardContent, CardHeader, CardTitle } from "../ui/card"
import { Badge } from "../ui/badge"
import { Button } from "../ui/button"
import { Progress } from "../ui/progress"

const threatMap = [
  { country: "United States", attacks: 1247, severity: "high", lat: 39.8283, lng: -98.5795 },
  { country: "China", attacks: 892, severity: "high", lat: 35.8617, lng: 104.1954 },
  { country: "Russia", attacks: 634, severity: "medium", lat: 61.524, lng: 105.3188 },
  { country: "Brazil", attacks: 423, severity: "medium", lat: -14.235, lng: -51.9253 },
  { country: "Germany", attacks: 287, severity: "low", lat: 51.1657, lng: 10.4515 },
]

const attackPatterns = [
  {
    type: "DDoS Attacks",
    count: 342,
    trend: "+23%",
    severity: "high",
    description: "Distributed denial of service attempts",
  },
  {
    type: "Phishing Campaigns",
    count: 189,
    trend: "+8%",
    severity: "medium",
    description: "Email-based social engineering",
  },
  {
    type: "Malware Infections",
    count: 156,
    trend: "-12%",
    severity: "high",
    description: "Malicious software detections",
  },
  {
    type: "Brute Force",
    count: 98,
    trend: "+45%",
    severity: "medium",
    description: "Password cracking attempts",
  },
]

const riskAssessment = [
  { category: "Network Security", score: 85, status: "good" },
  { category: "Endpoint Protection", score: 92, status: "excellent" },
  { category: "Email Security", score: 78, status: "fair" },
  { category: "Web Application", score: 88, status: "good" },
  { category: "Data Protection", score: 95, status: "excellent" },
]

const vulnerabilities = [
  {
    id: "CVE-2024-0001",
    severity: "Critical",
    title: "Remote Code Execution in Web Server",
    affected: 12,
    status: "patching",
  },
  {
    id: "CVE-2024-0002",
    severity: "High",
    title: "SQL Injection in Database Layer",
    affected: 5,
    status: "mitigated",
  },
  {
    id: "CVE-2024-0003",
    severity: "Medium",
    title: "Cross-Site Scripting Vulnerability",
    affected: 8,
    status: "pending",
  },
]

export function ThreatIntelligence() {
  return (
    <div className="space-y-6">
      {/* Threat Map Visualization */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center justify-between">
            <div className="flex items-center space-x-2">
              <Globe className="h-5 w-5 text-primary" />
              <span>Global Threat Map</span>
            </div>
            <Button variant="outline" size="sm">
              <Filter className="h-4 w-4 mr-2" />
              Filter
            </Button>
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="relative bg-card/30 rounded-lg p-6 min-h-[200px]">
            {/* Simulated world map with threat indicators */}
            <div className="absolute inset-0 flex items-center justify-center">
              <div className="text-center space-y-4">
                <Globe className="h-16 w-16 text-primary/50 mx-auto animate-pulse" />
                <p className="text-sm text-muted-foreground">Interactive threat map visualization</p>
              </div>
            </div>

            {/* Threat indicators overlay */}
            <div className="absolute top-4 right-4 space-y-2">
              {threatMap.slice(0, 3).map((threat, index) => (
                <div
                  key={index}
                  className="flex items-center space-x-2 bg-background/80 backdrop-blur-sm rounded-lg p-2"
                >
                  <div
                    className={`h-2 w-2 rounded-full ${
                      threat.severity === "high"
                        ? "bg-red-500 animate-pulse"
                        : threat.severity === "medium"
                          ? "bg-yellow-500"
                          : "bg-green-500"
                    }`}
                  />
                  <span className="text-xs font-medium">{threat.country}</span>
                  <Badge variant="outline" className="text-xs">
                    {threat.attacks}
                  </Badge>
                </div>
              ))}
            </div>
          </div>

          <div className="mt-4 grid grid-cols-2 md:grid-cols-5 gap-4">
            {threatMap.map((location, index) => (
              <div key={index} className="text-center">
                <div className="flex items-center justify-center space-x-1 mb-1">
                  <MapPin
                    className={`h-3 w-3 ${
                      location.severity === "high"
                        ? "text-red-500"
                        : location.severity === "medium"
                          ? "text-yellow-500"
                          : "text-green-500"
                    }`}
                  />
                  <span className="text-xs font-medium">{location.country}</span>
                </div>
                <p className="text-lg font-bold text-foreground">{location.attacks}</p>
                <p className="text-xs text-muted-foreground">attacks</p>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      <div className="grid lg:grid-cols-2 gap-6">
        {/* Attack Patterns */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center space-x-2">
              <AlertCircle className="h-5 w-5 text-primary" />
              <span>Attack Patterns</span>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {attackPatterns.map((pattern, index) => (
                <div
                  key={index}
                  className="flex items-center justify-between p-3 rounded-lg bg-card/30 border border-border/50"
                >
                  <div className="flex-1">
                    <div className="flex items-center space-x-2 mb-1">
                      <span className="font-medium text-foreground">{pattern.type}</span>
                      <Badge variant={pattern.severity === "high" ? "destructive" : "secondary"} className="text-xs">
                        {pattern.severity}
                      </Badge>
                    </div>
                    <p className="text-xs text-muted-foreground">{pattern.description}</p>
                  </div>
                  <div className="text-right">
                    <p className="text-lg font-bold text-foreground">{pattern.count}</p>
                    <div className="flex items-center space-x-1">
                      <TrendingUp
                        className={`h-3 w-3 ${pattern.trend.startsWith("+") ? "text-red-500" : "text-green-500"}`}
                      />
                      <span className={`text-xs ${pattern.trend.startsWith("+") ? "text-red-500" : "text-green-500"}`}>
                        {pattern.trend}
                      </span>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>

        {/* Risk Assessment */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center space-x-2">
              <Eye className="h-5 w-5 text-primary" />
              <span>Risk Assessment</span>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {riskAssessment.map((risk, index) => (
                <div key={index} className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-medium text-foreground">{risk.category}</span>
                    <div className="flex items-center space-x-2">
                      <span className="text-sm font-bold text-foreground">{risk.score}%</span>
                      <Badge
                        variant={
                          risk.status === "excellent" ? "secondary" : risk.status === "good" ? "outline" : "destructive"
                        }
                        className="text-xs"
                      >
                        {risk.status}
                      </Badge>
                    </div>
                  </div>
                  <Progress value={risk.score} className="h-2" />
                </div>
              ))}
            </div>

            <div className="mt-6 p-3 bg-primary/10 rounded-lg">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium text-foreground">Overall Risk Score</span>
                <span className="text-lg font-bold text-primary">87%</span>
              </div>
              <p className="text-xs text-muted-foreground mt-1">Above average security posture</p>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Vulnerability Scan Results */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center justify-between">
            <div className="flex items-center space-x-2">
              <AlertCircle className="h-5 w-5 text-primary" />
              <span>Recent Vulnerability Scan Results</span>
            </div>
            <Badge variant="outline">Last scan: 2 hours ago</Badge>
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="space-y-3">
            {vulnerabilities.map((vuln, index) => (
              <div
                key={index}
                className="flex items-center justify-between p-3 rounded-lg bg-card/30 border border-border/50"
              >
                <div className="flex-1">
                  <div className="flex items-center space-x-2 mb-1">
                    <Badge
                      variant={
                        vuln.severity === "Critical"
                          ? "destructive"
                          : vuln.severity === "High"
                            ? "secondary"
                            : "outline"
                      }
                      className="text-xs"
                    >
                      {vuln.severity}
                    </Badge>
                    <span className="font-mono text-xs text-muted-foreground">{vuln.id}</span>
                  </div>
                  <p className="font-medium text-foreground">{vuln.title}</p>
                  <p className="text-xs text-muted-foreground">Affected systems: {vuln.affected}</p>
                </div>
                <Badge
                  variant={
                    vuln.status === "mitigated" ? "secondary" : vuln.status === "patching" ? "outline" : "destructive"
                  }
                  className="text-xs"
                >
                  {vuln.status}
                </Badge>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  )
}


