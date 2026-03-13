// Demo data for guest users (tour mode)
// This data provides a realistic preview of the dashboard functionality
// without exposing actual user data to unauthenticated visitors

export const DEMO_STATS = {
  total_scans: 247,
  threats_detected: 23,
  phishing_attempts: 8,
  vulnerabilities: 157
};

export const DEMO_SCAN_HISTORY = [
  { name: 'Mon', threats: 5, phishing: 2, vulnerabilities: 12, scans: 35 },
  { name: 'Tue', threats: 3, phishing: 0, vulnerabilities: 8, scans: 28 },
  { name: 'Wed', threats: 7, phishing: 1, vulnerabilities: 15, scans: 42 },
  { name: 'Thu', threats: 2, phishing: 3, vulnerabilities: 6, scans: 31 },
  { name: 'Fri', threats: 4, phishing: 1, vulnerabilities: 11, scans: 38 },
  { name: 'Sat', threats: 1, phishing: 1, vulnerabilities: 4, scans: 19 },
  { name: 'Sun', threats: 1, phishing: 0, vulnerabilities: 2, scans: 15 }
];

export const DEMO_TOTAL_SCANS = [
  { name: 'Week 1', scans: 156 },
  { name: 'Week 2', scans: 189 },
  { name: 'Week 3', scans: 198 },
  { name: 'Week 4', scans: 172 },
  { name: 'Week 5', scans: 205 },
  { name: 'Week 6', scans: 187 },
  { name: 'Week 7', scans: 247 }
];

export const DEMO_USER_ACTIVITY = [
  {
    id: 'demo-1',
    action: 'threat analysis completed',
    target: 'example.com',
    time: '2:45 PM',
    status: 'blocked',
    type: 'threat-scan'
  },
  {
    id: 'demo-2', 
    action: 'phishing scan completed',
    target: 'suspicious-site.net',
    time: '2:30 PM',
    status: 'blocked',
    type: 'phishing-scan'
  },
  {
    id: 'demo-3',
    action: 'vulnerability scan completed', 
    target: 'company-website.com',
    time: '2:15 PM',
    status: 'completed',
    type: 'vulnerability-scan'
  },
  {
    id: 'demo-4',
    action: 'threat analysis completed',
    target: 'safe-domain.org',
    time: '2:00 PM', 
    status: 'clean',
    type: 'threat-scan'
  },
  {
    id: 'demo-5',
    action: 'phishing scan completed',
    target: 'legitimate-bank.com',
    time: '1:45 PM',
    status: 'clean',
    type: 'phishing-scan'
  }
];

// Demo data for other dashboard features that might be added in the future
export const DEMO_RECENT_ALERTS = [
  {
    id: 'alert-1',
    title: 'Suspicious Domain Detected',
    description: 'Potential phishing attempt blocked from suspicious-site.net',
    severity: 'high',
    time: '15 minutes ago',
    category: 'phishing'
  },
  {
    id: 'alert-2',
    title: 'Vulnerability Scan Complete',
    description: '12 vulnerabilities found and patched on company-website.com',
    severity: 'medium',
    time: '1 hour ago',
    category: 'vulnerability'
  },
  {
    id: 'alert-3',
    title: 'Clean Scan Result',
    description: 'No threats detected in routine scan of safe-domain.org',
    severity: 'low',
    time: '2 hours ago',
    category: 'clean'
  }
];

export const DEMO_SYSTEM_STATUS = {
  overall: 'operational',
  services: [
    { name: 'Threat Detection', status: 'operational', uptime: '99.9%' },
    { name: 'Phishing Scanner', status: 'operational', uptime: '99.8%' },
    { name: 'Vulnerability Scanner', status: 'operational', uptime: '99.7%' },
    { name: 'Real-time Monitoring', status: 'operational', uptime: '99.9%' }
  ],
  lastUpdate: new Date().toLocaleString()
};