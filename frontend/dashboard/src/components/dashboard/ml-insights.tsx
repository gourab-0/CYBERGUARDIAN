// \"use client\" - removed for React app

import { Brain, Target, TrendingUp, AlertTriangle, CheckCircle, Clock, Zap } from "lucide-react"
import { Card, CardContent, CardHeader, CardTitle } from "../ui/card"
import { Badge } from "../ui/badge"
import { Progress } from "../ui/progress"

const anomalyDetections = [
  {
    id: 1,
    type: "Network Anomaly",
    confidence: 94,
    description: "Unusual data transfer pattern detected",
    timestamp: "5 minutes ago",
    severity: "high",
    source: "Network Traffic Analysis",
  },
  {
    id: 2,
    type: "User Behavior",
    confidence: 87,
    description: "Atypical login time and location",
    timestamp: "12 minutes ago",
    severity: "medium",
    source: "User Activity Monitor",
  },
  {
    id: 3,
    type: "System Performance",
    confidence: 76,
    description: "Unexpected resource consumption spike",
    timestamp: "18 minutes ago",
    severity: "low",
    source: "System Monitor",
  },
]

const predictiveAnalysis = [
  {
    threat: "DDoS Attack",
    probability: 78,
    timeframe: "24-48 hours",
    indicators: ["Increased bot traffic", "Suspicious IP patterns", "Network latency spikes"],
    recommendation: "Activate DDoS protection protocols",
  },
  {
    threat: "Data Breach Attempt",
    probability: 45,
    timeframe: "3-7 days",
    indicators: ["Failed login attempts", "Database query anomalies", "Privilege escalation"],
    recommendation: "Enhance access controls and monitoring",
  },
  {
    threat: "Malware Infection",
    probability: 32,
    timeframe: "1-3 days",
    indicators: ["Email attachment patterns", "File system changes", "Network communications"],
    recommendation: "Update endpoint protection signatures",
  },
]

const modelPerformance = [
  {
    model: "Anomaly Detection",
    accuracy: 94.2,
    precision: 91.8,
    recall: 89.5,
    status: "optimal",
    lastTrained: "2 days ago",
  },
  {
    model: "Threat Classification",
    accuracy: 87.6,
    precision: 85.3,
    recall: 88.1,
    status: "good",
    lastTrained: "1 week ago",
  },
  {
    model: "Behavioral Analysis",
    accuracy: 92.1,
    precision: 90.4,
    recall: 87.9,
    status: "optimal",
    lastTrained: "3 days ago",
  },
]

const classificationResults = [
  { category: "Malware", count: 156, percentage: 35, trend: "+12%" },
  { category: "Phishing", count: 89, percentage: 20, trend: "-5%" },
  { category: "DDoS", count: 134, percentage: 30, trend: "+23%" },
  { category: "Intrusion", count: 67, percentage: 15, trend: "+8%" },
]

export function MLInsights() {
  return (
    <div className="space-y-6">
      {/* Anomaly Detection Results */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center space-x-2">
            <Brain className="h-5 w-5 text-primary" />
            <span>AI Anomaly Detection</span>
            <Badge variant="outline" className="ml-2">
              Real-time
            </Badge>
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="space-y-4">
            {anomalyDetections.map((anomaly) => (
              <div
                key={anomaly.id}
                className="flex items-start space-x-3 p-3 rounded-lg bg-card/30 border border-border/50"
              >
                <div
                  className={`h-2 w-2 rounded-full mt-2 ${
                    anomaly.severity === "high"
                      ? "bg-red-500 animate-pulse"
                      : anomaly.severity === "medium"
                        ? "bg-yellow-500"
                        : "bg-blue-500"
                  }`}
                />
                <div className="flex-1 min-w-0">
                  <div className="flex items-center justify-between mb-1">
                    <span className="font-medium text-foreground">{anomaly.type}</span>
                    <div className="flex items-center space-x-2">
                      <Badge variant="outline" className="text-xs">
                        {anomaly.confidence}% confidence
                      </Badge>
                      <span className="text-xs text-muted-foreground">{anomaly.timestamp}</span>
                    </div>
                  </div>
                  <p className="text-sm text-foreground">{anomaly.description}</p>
                  <p className="text-xs text-muted-foreground mt-1">Source: {anomaly.source}</p>
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      <div className="grid lg:grid-cols-2 gap-6">
        {/* Predictive Threat Analysis */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center space-x-2">
              <Target className="h-5 w-5 text-primary" />
              <span>Predictive Analysis</span>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {predictiveAnalysis.map((prediction, index) => (
                <div key={index} className="p-3 rounded-lg bg-card/30 border border-border/50">
                  <div className="flex items-center justify-between mb-2">
                    <span className="font-medium text-foreground">{prediction.threat}</span>
                    <Badge
                      variant={
                        prediction.probability > 70
                          ? "destructive"
                          : prediction.probability > 40
                            ? "secondary"
                            : "outline"
                      }
                      className="text-xs"
                    >
                      {prediction.probability}% risk
                    </Badge>
                  </div>
                  <div className="space-y-2">
                    <Progress value={prediction.probability} className="h-2" />
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-muted-foreground">Timeframe: {prediction.timeframe}</span>
                      <Clock className="h-3 w-3 text-muted-foreground" />
                    </div>
                  </div>
                  <div className="mt-2">
                    <p className="text-xs font-medium text-foreground mb-1">Key Indicators:</p>
                    <div className="flex flex-wrap gap-1">
                      {prediction.indicators.slice(0, 2).map((indicator, idx) => (
                        <Badge key={idx} variant="outline" className="text-xs">
                          {indicator}
                        </Badge>
                      ))}
                      {prediction.indicators.length > 2 && (
                        <Badge variant="outline" className="text-xs">
                          +{prediction.indicators.length - 2} more
                        </Badge>
                      )}
                    </div>
                  </div>
                  <div className="mt-2 p-2 bg-primary/10 rounded text-xs">
                    <span className="font-medium text-primary">Recommendation:</span>
                    <span className="text-foreground ml-1">{prediction.recommendation}</span>
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>

        {/* Model Performance Metrics */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center space-x-2">
              <Zap className="h-5 w-5 text-primary" />
              <span>Model Performance</span>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {modelPerformance.map((model, index) => (
                <div key={index} className="p-3 rounded-lg bg-card/30 border border-border/50">
                  <div className="flex items-center justify-between mb-2">
                    <span className="font-medium text-foreground">{model.model}</span>
                    <Badge variant={model.status === "optimal" ? "secondary" : "outline"} className="text-xs">
                      {model.status}
                    </Badge>
                  </div>

                  <div className="grid grid-cols-3 gap-2 mb-2">
                    <div className="text-center">
                      <p className="text-xs text-muted-foreground">Accuracy</p>
                      <p className="text-sm font-bold text-foreground">{model.accuracy}%</p>
                    </div>
                    <div className="text-center">
                      <p className="text-xs text-muted-foreground">Precision</p>
                      <p className="text-sm font-bold text-foreground">{model.precision}%</p>
                    </div>
                    <div className="text-center">
                      <p className="text-xs text-muted-foreground">Recall</p>
                      <p className="text-sm font-bold text-foreground">{model.recall}%</p>
                    </div>
                  </div>

                  <div className="flex items-center justify-between text-xs text-muted-foreground">
                    <span>Last trained: {model.lastTrained}</span>
                    <CheckCircle className="h-3 w-3 text-green-500" />
                  </div>
                </div>
              ))}
            </div>

            <div className="mt-4 p-3 bg-primary/10 rounded-lg">
              <div className="flex items-center space-x-2 mb-1">
                <Brain className="h-4 w-4 text-primary" />
                <span className="text-sm font-medium text-foreground">AI System Status</span>
              </div>
              <p className="text-xs text-muted-foreground">All models operational • Processing 2.3K events/min</p>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Classification Accuracy Display */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center space-x-2">
            <AlertTriangle className="h-5 w-5 text-primary" />
            <span>Threat Classification Results</span>
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {classificationResults.map((result, index) => (
              <div key={index} className="text-center p-4 rounded-lg bg-card/30 border border-border/50">
                <div className="mb-2">
                  <p className="text-2xl font-bold text-foreground">{result.count}</p>
                  <p className="text-sm text-muted-foreground">{result.category}</p>
                </div>
                <div className="space-y-1">
                  <Progress value={result.percentage} className="h-2" />
                  <div className="flex items-center justify-center space-x-1">
                    <TrendingUp
                      className={`h-3 w-3 ${result.trend.startsWith("+") ? "text-red-500" : "text-green-500"}`}
                    />
                    <span className={`text-xs ${result.trend.startsWith("+") ? "text-red-500" : "text-green-500"}`}>
                      {result.trend}
                    </span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  )
}


