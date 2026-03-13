// \"use client\" - removed for React app

import { BarChart3, Clock, Shield, Users, Network, FileText, TrendingUp, TrendingDown } from "lucide-react"
import { Card, CardContent, CardHeader, CardTitle } from "../ui/card"
import { Badge } from "../ui/badge"
import { Progress } from "../ui/progress"

const networkTrafficData = [
  { time: "00:00", inbound: 45, outbound: 32, threats: 2 },
  { time: "04:00", inbound: 38, outbound: 28, threats: 1 },
  { time: "08:00", inbound: 78, outbound: 65, threats: 5 },
  { time: "12:00", inbound: 92, outbound: 87, threats: 8 },
  { time: "16:00", inbound: 85, outbound: 79, threats: 6 },
  { time: "20:00", inbound: 67, outbound: 54, threats: 3 },
]

const incidentResponseMetrics = [
  {
    metric: "Mean Time to Detection (MTTD)",
    value: "4.2 min",
    target: "< 5 min",
    status: "good",
    trend: "-12%",
  },
  {
    metric: "Mean Time to Response (MTTR)",
    value: "18.5 min",
    target: "< 20 min",
    status: "good",
    trend: "-8%",
  },
  {
    metric: "Mean Time to Recovery (MTTR)",
    value: "2.3 hrs",
    target: "< 4 hrs",
    status: "excellent",
    trend: "-25%",
  },
  {
    metric: "False Positive Rate",
    value: "3.2%",
    target: "< 5%",
    status: "good",
    trend: "-15%",
  },
]

const securityEvents = [
  { category: "Authentication", count: 1247, percentage: 35, change: "+12%" },
  { category: "Network", count: 892, percentage: 25, change: "-5%" },
  { category: "Malware", count: 634, percentage: 18, change: "+23%" },
  { category: "Data Access", count: 423, percentage: 12, change: "+8%" },
  { category: "System", count: 356, percentage: 10, change: "-3%" },
]

const complianceStatus = [
  { framework: "SOC 2 Type II", status: "Compliant", score: 98, lastAudit: "2 months ago" },
  { framework: "ISO 27001", status: "Compliant", score: 95, lastAudit: "3 months ago" },
  { framework: "PCI DSS", status: "Compliant", score: 92, lastAudit: "1 month ago" },
  { framework: "GDPR", status: "Compliant", score: 89, lastAudit: "4 months ago" },
  { framework: "HIPAA", status: "Review Required", score: 78, lastAudit: "6 months ago" },
]

const performanceMetrics = [
  { name: "CPU Usage", value: 67, unit: "%", status: "normal" },
  { name: "Memory Usage", value: 84, unit: "%", status: "warning" },
  { name: "Network I/O", value: 45, unit: "Mbps", status: "normal" },
  { name: "Disk Usage", value: 72, unit: "%", status: "normal" },
  { name: "Active Connections", value: 1247, unit: "", status: "normal" },
  { name: "Queue Depth", value: 23, unit: "", status: "normal" },
]

export function SecurityMetrics() {
  return (
    <div className="space-y-6">
      {/* Network Traffic Analysis */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center space-x-2">
            <Network className="h-5 w-5 text-primary" />
            <span>Network Traffic Analysis</span>
            <Badge variant="outline" className="ml-2">
              Last 24 hours
            </Badge>
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="space-y-4">
            {/* Simulated chart area */}
            <div className="h-48 bg-card/30 rounded-lg p-4 flex items-center justify-center">
              <div className="text-center space-y-2">
                <BarChart3 className="h-12 w-12 text-primary/50 mx-auto" />
                <p className="text-sm text-muted-foreground">Network traffic visualization</p>
                <p className="text-xs text-muted-foreground">Real-time data processing</p>
              </div>
            </div>

            {/* Traffic summary */}
            <div className="grid grid-cols-2 md:grid-cols-6 gap-4">
              {networkTrafficData.map((data, index) => (
                <div key={index} className="text-center p-3 rounded-lg bg-card/30 border border-border/50">
                  <p className="text-xs text-muted-foreground mb-1">{data.time}</p>
                  <div className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-green-500">In:</span>
                      <span className="font-medium">{data.inbound}MB</span>
                    </div>
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-blue-500">Out:</span>
                      <span className="font-medium">{data.outbound}MB</span>
                    </div>
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-red-500">Threats:</span>
                      <span className="font-medium">{data.threats}</span>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="grid lg:grid-cols-2 gap-6">
        {/* Incident Response Time Tracking */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center space-x-2">
              <Clock className="h-5 w-5 text-primary" />
              <span>Response Time Metrics</span>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {incidentResponseMetrics.map((metric, index) => (
                <div key={index} className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-medium text-foreground">{metric.metric}</span>
                    <Badge
                      variant={
                        metric.status === "excellent"
                          ? "secondary"
                          : metric.status === "good"
                            ? "outline"
                            : "destructive"
                      }
                      className="text-xs"
                    >
                      {metric.status}
                    </Badge>
                  </div>
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-2">
                      <span className="text-lg font-bold text-foreground">{metric.value}</span>
                      <span className="text-xs text-muted-foreground">Target: {metric.target}</span>
                    </div>
                    <div className="flex items-center space-x-1">
                      {metric.trend.startsWith("-") ? (
                        <TrendingDown className="h-3 w-3 text-green-500" />
                      ) : (
                        <TrendingUp className="h-3 w-3 text-red-500" />
                      )}
                      <span className={`text-xs ${metric.trend.startsWith("-") ? "text-green-500" : "text-red-500"}`}>
                        {metric.trend}
                      </span>
                    </div>
                  </div>
                  <Progress
                    value={metric.status === "excellent" ? 95 : metric.status === "good" ? 80 : 60}
                    className="h-2"
                  />
                </div>
              ))}
            </div>
          </CardContent>
        </Card>

        {/* Security Event Correlation */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center space-x-2">
              <Shield className="h-5 w-5 text-primary" />
              <span>Security Event Correlation</span>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {securityEvents.map((event, index) => (
                <div
                  key={index}
                  className="flex items-center justify-between p-3 rounded-lg bg-card/30 border border-border/50"
                >
                  <div className="flex-1">
                    <div className="flex items-center justify-between mb-1">
                      <span className="font-medium text-foreground">{event.category}</span>
                      <span className="text-lg font-bold text-foreground">{event.count}</span>
                    </div>
                    <div className="flex items-center justify-between">
                      <Progress value={event.percentage} className="h-2 flex-1 mr-2" />
                      <div className="flex items-center space-x-1">
                        {event.change.startsWith("+") ? (
                          <TrendingUp className="h-3 w-3 text-red-500" />
                        ) : (
                          <TrendingDown className="h-3 w-3 text-green-500" />
                        )}
                        <span className={`text-xs ${event.change.startsWith("+") ? "text-red-500" : "text-green-500"}`}>
                          {event.change}
                        </span>
                      </div>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="grid lg:grid-cols-2 gap-6">
        {/* Compliance Status Monitoring */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center space-x-2">
              <FileText className="h-5 w-5 text-primary" />
              <span>Compliance Status</span>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {complianceStatus.map((compliance, index) => (
                <div
                  key={index}
                  className="flex items-center justify-between p-3 rounded-lg bg-card/30 border border-border/50"
                >
                  <div className="flex-1">
                    <div className="flex items-center justify-between mb-1">
                      <span className="font-medium text-foreground">{compliance.framework}</span>
                      <Badge
                        variant={compliance.status === "Compliant" ? "secondary" : "destructive"}
                        className="text-xs"
                      >
                        {compliance.status}
                      </Badge>
                    </div>
                    <div className="flex items-center justify-between">
                      <div className="flex items-center space-x-2">
                        <Progress value={compliance.score} className="h-2 w-20" />
                        <span className="text-sm font-bold text-foreground">{compliance.score}%</span>
                      </div>
                      <span className="text-xs text-muted-foreground">{compliance.lastAudit}</span>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>

        {/* System Resource Monitor */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center space-x-2">
              <Users className="h-5 w-5 text-primary" />
              <span>System Performance</span>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-2 gap-4">
              {performanceMetrics.map((metric, index) => (
                <div key={index} className="text-center p-3 rounded-lg bg-card/30 border border-border/50">
                  <p className="text-xs text-muted-foreground mb-1">{metric.name}</p>
                  <p className="text-lg font-bold text-foreground">
                    {metric.value}
                    {metric.unit}
                  </p>
                  <div className="mt-1">
                    <Badge
                      variant={
                        metric.status === "normal"
                          ? "secondary"
                          : metric.status === "warning"
                            ? "destructive"
                            : "outline"
                      }
                      className="text-xs"
                    >
                      {metric.status}
                    </Badge>
                  </div>
                </div>
              ))}
            </div>

            <div className="mt-4 p-3 bg-primary/10 rounded-lg">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium text-foreground">System Health</span>
                <span className="text-sm font-bold text-primary">92%</span>
              </div>
              <p className="text-xs text-muted-foreground mt-1">All critical systems operational</p>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  )
}


