import { Shield, AlertTriangle, CheckCircle, Clock, TrendingUp, TrendingDown, Activity } from "lucide-react"
import { Card, CardContent, CardHeader, CardTitle } from "../ui/card"
import { Badge } from "../ui/badge"
import { Progress } from "../ui/progress"

const securityMetrics = [
  {
    title: "Threat Detection Status",
    value: "ACTIVE",
    icon: Shield,
    status: "success",
    description: "All systems monitoring",
    trend: "+2.3%",
  },
  {
    title: "Active Incidents",
    value: "3",
    icon: AlertTriangle,
    status: "warning",
    description: "Requires attention",
    trend: "-15%",
  },
  {
    title: "Resolved Today",
    value: "47",
    icon: CheckCircle,
    status: "success",
    description: "Incidents closed",
    trend: "+8.2%",
  },
  {
    title: "Avg Response Time",
    value: "4.2m",
    icon: Clock,
    status: "info",
    description: "Below target",
    trend: "-12%",
  },
]

const recentAlerts = [
  {
    id: 1,
    type: "Critical",
    message: "Suspicious login attempt detected from unknown IP",
    timestamp: "2 minutes ago",
    source: "Authentication System",
    severity: "high",
  },
  {
    id: 2,
    type: "Warning",
    message: "Unusual network traffic pattern identified",
    timestamp: "8 minutes ago",
    source: "Network Monitor",
    severity: "medium",
  },
  {
    id: 3,
    type: "Info",
    message: "Security scan completed successfully",
    timestamp: "15 minutes ago",
    source: "Vulnerability Scanner",
    severity: "low",
  },
  {
    id: 4,
    type: "Critical",
    message: "Malware signature detected in email attachment",
    timestamp: "23 minutes ago",
    source: "Email Security",
    severity: "high",
  },
]

const systemHealth = [
  { name: "Firewall", status: "operational", uptime: 99.9 },
  { name: "IDS/IPS", status: "operational", uptime: 98.7 },
  { name: "SIEM", status: "degraded", uptime: 95.2 },
  { name: "Endpoint Protection", status: "operational", uptime: 99.5 },
]

export function SecurityOverview() {
  return (
    <div className="space-y-6">
      {/* Security Metrics Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {securityMetrics.map((metric, index) => (
          <Card key={index} className="relative overflow-hidden">
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium text-muted-foreground">{metric.title}</CardTitle>
              <metric.icon
                className={`h-4 w-4 ${
                  metric.status === "success"
                    ? "text-green-500"
                    : metric.status === "warning"
                      ? "text-yellow-500"
                      : metric.status === "info"
                        ? "text-blue-500"
                        : "text-red-500"
                }`}
              />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold text-foreground">{metric.value}</div>
              <p className="text-xs text-muted-foreground mt-1">{metric.description}</p>
              <div className="flex items-center mt-2">
                {metric.trend.startsWith("+") ? (
                  <TrendingUp className="h-3 w-3 text-green-500 mr-1" />
                ) : (
                  <TrendingDown className="h-3 w-3 text-red-500 mr-1" />
                )}
                <span className={`text-xs ${metric.trend.startsWith("+") ? "text-green-500" : "text-red-500"}`}>
                  {metric.trend}
                </span>
                <span className="text-xs text-muted-foreground ml-1">vs last week</span>
              </div>
            </CardContent>
            <div
              className={`absolute bottom-0 left-0 right-0 h-1 ${
                metric.status === "success"
                  ? "bg-green-500"
                  : metric.status === "warning"
                    ? "bg-yellow-500"
                    : metric.status === "info"
                      ? "bg-blue-500"
                      : "bg-red-500"
              }`}
            />
          </Card>
        ))}
      </div>

      <div className="grid lg:grid-cols-3 gap-6">
        {/* Security Alerts Feed */}
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle className="flex items-center space-x-2">
              <Activity className="h-5 w-5 text-primary" />
              <span>Recent Security Alerts</span>
              <Badge variant="destructive" className="ml-2">
                Live
              </Badge>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {recentAlerts.map((alert) => (
                <div
                  key={alert.id}
                  className="flex items-start space-x-3 p-3 rounded-lg bg-card/50 border border-border/50"
                >
                  <div
                    className={`h-2 w-2 rounded-full mt-2 ${
                      alert.severity === "high"
                        ? "bg-red-500 animate-pulse"
                        : alert.severity === "medium"
                          ? "bg-yellow-500"
                          : "bg-blue-500"
                    }`}
                  />
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center justify-between">
                      <Badge
                        variant={
                          alert.severity === "high"
                            ? "destructive"
                            : alert.severity === "medium"
                              ? "secondary"
                              : "outline"
                        }
                        className="text-xs"
                      >
                        {alert.type}
                      </Badge>
                      <span className="text-xs text-muted-foreground">{alert.timestamp}</span>
                    </div>
                    <p className="text-sm text-foreground mt-1">{alert.message}</p>
                    <p className="text-xs text-muted-foreground mt-1">Source: {alert.source}</p>
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>

        {/* System Health Monitor */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center space-x-2">
              <Shield className="h-5 w-5 text-primary" />
              <span>System Health</span>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {systemHealth.map((system, index) => (
                <div key={index} className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-medium text-foreground">{system.name}</span>
                    <Badge
                      variant={
                        system.status === "operational"
                          ? "secondary"
                          : system.status === "degraded"
                            ? "destructive"
                            : "outline"
                      }
                      className="text-xs"
                    >
                      {system.status}
                    </Badge>
                  </div>
                  <div className="space-y-1">
                    <div className="flex justify-between text-xs">
                      <span className="text-muted-foreground">Uptime</span>
                      <span className="text-foreground">{system.uptime}%</span>
                    </div>
                    <Progress value={system.uptime} className="h-2" />
                  </div>
                </div>
              ))}
            </div>

            <div className="mt-6 p-3 bg-primary/10 rounded-lg">
              <div className="flex items-center space-x-2">
                <div className="h-2 w-2 bg-green-500 rounded-full animate-pulse" />
                <span className="text-sm font-medium text-foreground">Overall Status</span>
              </div>
              <p className="text-xs text-muted-foreground mt-1">3 of 4 systems operational</p>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  )
}


