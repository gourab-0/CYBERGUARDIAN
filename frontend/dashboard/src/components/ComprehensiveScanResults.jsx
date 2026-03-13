import React, { useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from './ui/card';
import { Badge } from './ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from './ui/tabs';
import { 
  Shield, 
  Globe, 
  Server, 
  Lock, 
  MapPin, 
  AlertTriangle, 
  CheckCircle, 
  XCircle,
  Info,
  Eye,
  Network,
  Database,
  Clock,
  Flag
} from 'lucide-react';

const ComprehensiveScanResults = ({ results, isVisible, onClose }) => {
  const [activeTab, setActiveTab] = useState('overview');

  if (!isVisible || !results) return null;

  const getThreatBadgeColor = (level) => {
    switch (level?.toUpperCase()) {
      case 'CRITICAL': return 'bg-red-600 text-white';
      case 'HIGH': return 'bg-orange-600 text-white';
      case 'MEDIUM': return 'bg-yellow-600 text-white';
      case 'LOW': return 'bg-green-600 text-white';
      default: return 'bg-gray-600 text-white';
    }
  };

  const formatDate = (dateString) => {
    if (!dateString) return 'N/A';
    try {
      return new Date(dateString).toLocaleDateString('en-US', {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
      });
    } catch {
      return dateString;
    }
  };

  const OverviewTab = () => (
    <div className="space-y-6">
      {/* Threat Level Summary */}
      <Card className="bg-slate-800/50 border-slate-700">
        <CardHeader>
          <CardTitle className="text-white flex items-center gap-2">
            <Shield className="h-5 w-5 text-red-400" />
            Threat Assessment
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="text-center">
              <div className="text-2xl font-bold text-white mb-2">
                {results.summary?.threat_score || 0}/100
              </div>
              <div className="text-gray-400">Threat Score</div>
            </div>
            <div className="text-center">
              <Badge className={`${getThreatBadgeColor(results.summary?.overall_threat_level)} mb-2`}>
                {results.summary?.overall_threat_level || 'UNKNOWN'}
              </Badge>
              <div className="text-gray-400">Threat Level</div>
            </div>
            <div className="text-center">
              <div className="text-2xl font-bold text-white mb-2">
                {results.summary?.successful_checks || 0}/{results.summary?.total_checks || 0}
              </div>
              <div className="text-gray-400">Checks Passed</div>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Quick Summary Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card className="bg-slate-800/50 border-slate-700">
          <CardContent className="p-4">
            <div className="flex items-center gap-2 mb-2">
              <Globe className="h-4 w-4 text-blue-400" />
              <span className="text-white font-medium">Domain Info</span>
            </div>
            <div className="text-sm text-gray-400">
              Registrar: {results.results?.whois?.registrar || 'Unknown'}
            </div>
            <div className="text-sm text-gray-400">
              Age: {results.results?.whois?.domain_age_readable || 'Unknown'}
            </div>
          </CardContent>
        </Card>

        <Card className="bg-slate-800/50 border-slate-700">
          <CardContent className="p-4">
            <div className="flex items-center gap-2 mb-2">
              <MapPin className="h-4 w-4 text-green-400" />
              <span className="text-white font-medium">Location</span>
            </div>
            <div className="text-sm text-gray-400">
              {results.results?.geolocation?.country || 'Unknown'}
            </div>
            <div className="text-sm text-gray-400">
              ISP: {results.results?.geolocation?.isp || 'Unknown'}
            </div>
          </CardContent>
        </Card>

        <Card className="bg-slate-800/50 border-slate-700">
          <CardContent className="p-4">
            <div className="flex items-center gap-2 mb-2">
              <Lock className={`h-4 w-4 ${results.results?.ssl?.success ? 'text-green-400' : 'text-red-400'}`} />
              <span className="text-white font-medium">SSL Status</span>
            </div>
            <div className="text-sm text-gray-400">
              {results.results?.ssl?.success ? 'Valid Certificate' : 'Certificate Issues'}
            </div>
            <div className="text-sm text-gray-400">
              Issuer: {results.results?.ssl?.issuer?.organizationName || 'N/A'}
            </div>
          </CardContent>
        </Card>

        <Card className="bg-slate-800/50 border-slate-700">
          <CardContent className="p-4">
            <div className="flex items-center gap-2 mb-2">
              <Network className="h-4 w-4 text-purple-400" />
              <span className="text-white font-medium">Open Ports</span>
            </div>
            <div className="text-sm text-gray-400">
              {results.results?.port_scan?.open_ports?.length || 0} detected
            </div>
            <div className="text-sm text-gray-400">
              Common: {results.results?.port_scan?.open_ports?.some(p => 
                (typeof p === 'object' ? p.port : p) === 443
              ) ? 'HTTPS' : ''} 
              {results.results?.port_scan?.open_ports?.some(p => 
                (typeof p === 'object' ? p.port : p) === 80
              ) ? ' HTTP' : ''}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Security Highlights and Risk Indicators */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <Card className="bg-slate-800/50 border-slate-700">
          <CardHeader>
            <CardTitle className="text-white flex items-center gap-2">
              <CheckCircle className="h-5 w-5 text-green-400" />
              Security Highlights
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              {results.summary?.security_highlights?.length > 0 ? (
                results.summary.security_highlights.map((highlight, index) => (
                  <div key={index} className="flex items-center gap-2 text-sm">
                    <CheckCircle className="h-4 w-4 text-green-400" />
                    <span className="text-gray-300">{highlight}</span>
                  </div>
                ))
              ) : (
                <div className="text-gray-500 text-sm">No security highlights found</div>
              )}
            </div>
          </CardContent>
        </Card>

        <Card className="bg-slate-800/50 border-slate-700">
          <CardHeader>
            <CardTitle className="text-white flex items-center gap-2">
              <AlertTriangle className="h-5 w-5 text-red-400" />
              Risk Indicators
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              {results.summary?.risk_indicators?.length > 0 ? (
                results.summary.risk_indicators.map((risk, index) => (
                  <div key={index} className="flex items-center gap-2 text-sm">
                    <AlertTriangle className="h-4 w-4 text-red-400" />
                    <span className="text-gray-300">{risk}</span>
                  </div>
                ))
              ) : (
                <div className="text-gray-500 text-sm">No risk indicators found</div>
              )}
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );

  const WhoisTab = () => {
    const whoisData = results.results?.whois;
    if (!whoisData?.success) {
      return (
        <Card className="bg-slate-800/50 border-slate-700">
          <CardContent className="p-6 text-center">
            <XCircle className="h-12 w-12 text-red-400 mx-auto mb-4" />
            <div className="text-white">WHOIS lookup failed</div>
            <div className="text-gray-400 text-sm mt-2">{whoisData?.error}</div>
          </CardContent>
        </Card>
      );
    }

    return (
      <div className="space-y-6">
        <Card className="bg-slate-800/50 border-slate-700">
          <CardHeader>
            <CardTitle className="text-white flex items-center gap-2">
              <Database className="h-5 w-5 text-blue-400" />
              Domain Registration
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <div className="space-y-4">
                <div>
                  <label className="text-gray-400 text-sm">Domain</label>
                  <div className="text-white">{whoisData.domain}</div>
                </div>
                <div>
                  <label className="text-gray-400 text-sm">Registrar</label>
                  <div className="text-white">{whoisData.registrar || 'N/A'}</div>
                </div>
                <div>
                  <label className="text-gray-400 text-sm">Creation Date</label>
                  <div className="text-white">{formatDate(whoisData.creation_date)}</div>
                </div>
                <div>
                  <label className="text-gray-400 text-sm">Expiration Date</label>
                  <div className="text-white">{formatDate(whoisData.expiration_date)}</div>
                </div>
              </div>
              <div className="space-y-4">
                <div>
                  <label className="text-gray-400 text-sm">Domain Age</label>
                  <div className="text-white">{whoisData.domain_age_readable || 'Unknown'}</div>
                </div>
                <div>
                  <label className="text-gray-400 text-sm">Owner Name</label>
                  <div className="text-white">{whoisData.owner_name || 'Private/Protected'}</div>
                </div>
                <div>
                  <label className="text-gray-400 text-sm">Owner Organization</label>
                  <div className="text-white">{whoisData.owner_org || 'N/A'}</div>
                </div>
                <div>
                  <label className="text-gray-400 text-sm">Country</label>
                  <div className="text-white">{whoisData.owner_country || 'N/A'}</div>
                </div>
              </div>
            </div>
          </CardContent>
        </Card>

        {whoisData.name_servers?.length > 0 && (
          <Card className="bg-slate-800/50 border-slate-700">
            <CardHeader>
              <CardTitle className="text-white flex items-center gap-2">
                <Server className="h-5 w-5 text-purple-400" />
                Name Servers
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                {whoisData.name_servers.map((ns, index) => (
                  <div key={index} className="text-gray-300 text-sm p-2 bg-slate-700/50 rounded">
                    {ns}
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        )}
      </div>
    );
  };

  const DNSTab = () => {
    const dnsData = results.results?.dns;
    if (!dnsData?.success) {
      return (
        <Card className="bg-slate-800/50 border-slate-700">
          <CardContent className="p-6 text-center">
            <XCircle className="h-12 w-12 text-red-400 mx-auto mb-4" />
            <div className="text-white">DNS analysis failed</div>
            <div className="text-gray-400 text-sm mt-2">{dnsData?.error}</div>
          </CardContent>
        </Card>
      );
    }

    return (
      <div className="space-y-6">
        <Card className="bg-slate-800/50 border-slate-700">
          <CardHeader>
            <CardTitle className="text-white flex items-center gap-2">
              <Network className="h-5 w-5 text-blue-400" />
              DNS Records
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {Object.entries(dnsData.records || {}).map(([recordType, records]) => (
                records?.length > 0 && (
                  <div key={recordType}>
                    <label className="text-gray-400 text-sm font-medium">{recordType} Records</label>
                    <div className="mt-2 space-y-1">
                      {records.map((record, index) => (
                        <div key={index} className="text-white text-sm p-2 bg-slate-700/50 rounded">
                          {record}
                        </div>
                      ))}
                    </div>
                  </div>
                )
              ))}
            </div>
          </CardContent>
        </Card>

        <Card className="bg-slate-800/50 border-slate-700">
          <CardHeader>
            <CardTitle className="text-white flex items-center gap-2">
              <Shield className="h-5 w-5 text-green-400" />
              Security Features
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div>
                <label className="text-gray-400 text-sm">SPF Records</label>
                <div className="text-white text-sm">
                  {dnsData.security_features?.spf?.length > 0 ? (
                    <CheckCircle className="h-4 w-4 text-green-400 inline mr-1" />
                  ) : (
                    <XCircle className="h-4 w-4 text-red-400 inline mr-1" />
                  )}
                  {dnsData.security_features?.spf?.length > 0 ? 'Configured' : 'Not Found'}
                </div>
              </div>
              <div>
                <label className="text-gray-400 text-sm">DMARC Records</label>
                <div className="text-white text-sm">
                  {dnsData.security_features?.dmarc?.length > 0 ? (
                    <CheckCircle className="h-4 w-4 text-green-400 inline mr-1" />
                  ) : (
                    <XCircle className="h-4 w-4 text-red-400 inline mr-1" />
                  )}
                  {dnsData.security_features?.dmarc?.length > 0 ? 'Configured' : 'Not Found'}
                </div>
              </div>
              <div>
                <label className="text-gray-400 text-sm">DKIM Records</label>
                <div className="text-white text-sm">
                  {dnsData.security_features?.dkim?.length > 0 ? (
                    <CheckCircle className="h-4 w-4 text-green-400 inline mr-1" />
                  ) : (
                    <XCircle className="h-4 w-4 text-red-400 inline mr-1" />
                  )}
                  {dnsData.security_features?.dkim?.length > 0 ? 'Configured' : 'Not Found'}
                </div>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    );
  };

  const SSLTab = () => {
    const sslData = results.results?.ssl;
    if (!sslData?.success) {
      return (
        <Card className="bg-slate-800/50 border-slate-700">
          <CardContent className="p-6 text-center">
            <XCircle className="h-12 w-12 text-red-400 mx-auto mb-4" />
            <div className="text-white">SSL certificate analysis failed</div>
            <div className="text-gray-400 text-sm mt-2">{sslData?.error}</div>
          </CardContent>
        </Card>
      );
    }

    return (
      <div className="space-y-6">
        <Card className="bg-slate-800/50 border-slate-700">
          <CardHeader>
            <CardTitle className="text-white flex items-center gap-2">
              <Lock className="h-5 w-5 text-green-400" />
              SSL Certificate Details
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <div className="space-y-4">
                <div>
                  <label className="text-gray-400 text-sm">Subject</label>
                  <div className="text-white">{sslData.subject?.commonName || 'N/A'}</div>
                </div>
                <div>
                  <label className="text-gray-400 text-sm">Issuer</label>
                  <div className="text-white">{sslData.issuer?.organizationName || 'N/A'}</div>
                </div>
                <div>
                  <label className="text-gray-400 text-sm">Valid From</label>
                  <div className="text-white">{sslData.not_before || 'N/A'}</div>
                </div>
                <div>
                  <label className="text-gray-400 text-sm">Valid Until</label>
                  <div className="text-white">{sslData.not_after || 'N/A'}</div>
                </div>
              </div>
              <div className="space-y-4">
                <div>
                  <label className="text-gray-400 text-sm">Protocol</label>
                  <div className="text-white">{sslData.protocol || 'N/A'}</div>
                </div>
                <div>
                  <label className="text-gray-400 text-sm">Cipher Suite</label>
                  <div className="text-white text-xs">{sslData.cipher?.[0] || 'N/A'}</div>
                </div>
                <div>
                  <label className="text-gray-400 text-sm">Serial Number</label>
                  <div className="text-white text-xs">{sslData.serial_number || 'N/A'}</div>
                </div>
                <div>
                  <label className="text-gray-400 text-sm">Version</label>
                  <div className="text-white">{sslData.version || 'N/A'}</div>
                </div>
              </div>
            </div>

            {sslData.subject_alt_names?.length > 0 && (
              <div className="mt-6">
                <label className="text-gray-400 text-sm">Subject Alternative Names</label>
                <div className="mt-2 flex flex-wrap gap-2">
                  {sslData.subject_alt_names.map((name, index) => (
                    <Badge key={index} className="bg-blue-600 text-white text-xs">
                      {name}
                    </Badge>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    );
  };

  const NetworkTab = () => {
    const geoData = results.results?.geolocation;
    const portData = results.results?.port_scan;

    return (
      <div className="space-y-6">
        {geoData?.success && (
          <Card className="bg-slate-800/50 border-slate-700">
            <CardHeader>
              <CardTitle className="text-white flex items-center gap-2">
                <MapPin className="h-5 w-5 text-green-400" />
                Geolocation Information
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div className="space-y-4">
                  <div>
                    <label className="text-gray-400 text-sm">IP Address</label>
                    <div className="text-white">{results.target_ip}</div>
                  </div>
                  <div>
                    <label className="text-gray-400 text-sm">Country</label>
                    <div className="text-white flex items-center gap-2">
                      <Flag className="h-4 w-4" />
                      {geoData.country} ({geoData.country_code})
                    </div>
                  </div>
                  <div>
                    <label className="text-gray-400 text-sm">Region/City</label>
                    <div className="text-white">{geoData.region}, {geoData.city}</div>
                  </div>
                  <div>
                    <label className="text-gray-400 text-sm">Coordinates</label>
                    <div className="text-white">{geoData.latitude}, {geoData.longitude}</div>
                  </div>
                </div>
                <div className="space-y-4">
                  <div>
                    <label className="text-gray-400 text-sm">ISP</label>
                    <div className="text-white">{geoData.isp}</div>
                  </div>
                  <div>
                    <label className="text-gray-400 text-sm">Organization</label>
                    <div className="text-white">{geoData.organization}</div>
                  </div>
                  <div>
                    <label className="text-gray-400 text-sm">ASN</label>
                    <div className="text-white">{geoData.asn}</div>
                  </div>
                  <div>
                    <label className="text-gray-400 text-sm">Timezone</label>
                    <div className="text-white">{geoData.timezone}</div>
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>
        )}

        {portData?.success && (
          <Card className="bg-slate-800/50 border-slate-700">
            <CardHeader>
              <CardTitle className="text-white flex items-center gap-2">
                <Server className="h-5 w-5 text-purple-400" />
                Port Scan Results
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div>
                  <label className="text-gray-400 text-sm">Open Ports ({portData.open_ports?.length || 0})</label>
                  <div className="mt-2 space-y-1">
                    {portData.open_ports?.length > 0 ? (
                      portData.open_ports.map((portInfo, index) => (
                        <Badge key={index} className="bg-green-600 text-white mr-2 mb-1" title={`Service: ${portInfo.service || 'Unknown'}`}>
                          {typeof portInfo === 'object' ? portInfo.port : portInfo}
                        </Badge>
                      ))
                    ) : (
                      <div className="text-gray-500 text-sm">No open ports detected</div>
                    )}
                  </div>
                </div>
                <div>
                  <label className="text-gray-400 text-sm">Scan Summary</label>
                  <div className="mt-2 space-y-2 text-sm">
                    <div className="text-gray-300">
                      Total Ports Scanned: {portData.scan_statistics?.total_ports_scanned || portData.total_scanned || 0}
                    </div>
                    <div className="text-gray-300">
                      Open: {portData.open_ports?.length || 0}
                    </div>
                    <div className="text-gray-300">
                      Closed/Filtered: {(portData.closed_ports?.length || 0) + (portData.filtered_ports?.length || 0)}
                    </div>
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>
        )}
      </div>
    );
  };

  const ThreatTab = () => {
    const phishingData = results.results?.phishing_detection;
    const phishtankData = results.results?.phishtank_blacklist;

    return (
      <div className="space-y-6">
        {phishingData && (
          <Card className="bg-slate-800/50 border-slate-700">
            <CardHeader>
              <CardTitle className="text-white flex items-center gap-2">
                <Eye className="h-5 w-5 text-red-400" />
                ML Phishing Detection
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div className="space-y-4">
                  <div>
                    <label className="text-gray-400 text-sm">Detection Result</label>
                    <div className="text-white flex items-center gap-2">
                      {phishingData.is_phishing ? (
                        <XCircle className="h-4 w-4 text-red-400" />
                      ) : (
                        <CheckCircle className="h-4 w-4 text-green-400" />
                      )}
                      {phishingData.is_phishing ? 'PHISHING DETECTED' : 'LEGITIMATE SITE'}
                    </div>
                  </div>
                  <div>
                    <label className="text-gray-400 text-sm">Confidence Score</label>
                    <div className="text-white">{phishingData.confidence_percentage}%</div>
                  </div>
                </div>
                <div className="space-y-4">
                  <div>
                    <label className="text-gray-400 text-sm">Analysis Method</label>
                    <div className="text-white">Machine Learning</div>
                  </div>
                  <div>
                    <label className="text-gray-400 text-sm">Model Type</label>
                    <div className="text-white">Trained Classification Model</div>
                  </div>
                </div>
              </div>

              {phishingData.risk_factors?.length > 0 && (
                <div className="mt-6">
                  <label className="text-gray-400 text-sm">Risk Factors</label>
                  <div className="mt-2 space-y-2">
                    {phishingData.risk_factors.map((factor, index) => (
                      <div key={index} className="flex items-center gap-2 text-sm">
                        <AlertTriangle className="h-4 w-4 text-yellow-400" />
                        <span className="text-gray-300">{factor}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        )}

        {phishtankData && (
          <Card className="bg-slate-800/50 border-slate-700">
            <CardHeader>
              <CardTitle className="text-white flex items-center gap-2">
                <Database className="h-5 w-5 text-orange-400" />
                PhishTank Blacklist Check
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div className="space-y-4">
                  <div>
                    <label className="text-gray-400 text-sm">Blacklist Status</label>
                    <div className="text-white flex items-center gap-2">
                      {phishtankData.is_malicious ? (
                        <XCircle className="h-4 w-4 text-red-400" />
                      ) : (
                        <CheckCircle className="h-4 w-4 text-green-400" />
                      )}
                      {phishtankData.is_malicious ? 'BLACKLISTED' : 'CLEAN'}
                    </div>
                  </div>
                  <div>
                    <label className="text-gray-400 text-sm">Verification Source</label>
                    <div className="text-white">{phishtankData.verification}</div>
                  </div>
                </div>
                <div className="space-y-4">
                  <div>
                    <label className="text-gray-400 text-sm">Database</label>
                    <div className="text-white">PhishTank Community</div>
                  </div>
                  <div>
                    <label className="text-gray-400 text-sm">Last Updated</label>
                    <div className="text-white">Real-time</div>
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>
        )}
      </div>
    );
  };

  return (
    <div className="fixed inset-0 bg-black/80 backdrop-blur-sm flex items-center justify-center z-50 p-4">
      <div className="bg-slate-900 rounded-xl border border-slate-700 w-full max-w-6xl max-h-[90vh] overflow-hidden">
        {/* Header */}
        <div className="p-6 border-b border-slate-700 flex items-center justify-between">
          <div>
            <h2 className="text-xl font-bold text-white mb-2">Comprehensive Security Analysis</h2>
            <div className="flex items-center gap-4 text-sm text-gray-400">
              <span>Target: {results.target_domain}</span>
              <span>•</span>
              <span>IP: {results.target_ip}</span>
              <span>•</span>
              <span>Duration: {results.scan_duration?.toFixed(2)}s</span>
            </div>
          </div>
          <button
            onClick={onClose}
            className="text-gray-400 hover:text-white transition-colors duration-200"
          >
            <XCircle className="h-6 w-6" />
          </button>
        </div>

        {/* Content */}
        <div className="p-6 overflow-y-auto max-h-[calc(90vh-120px)]">
          <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
            <TabsList className="grid w-full grid-cols-6 mb-6">
              <TabsTrigger value="overview">Overview</TabsTrigger>
              <TabsTrigger value="whois">WHOIS</TabsTrigger>
              <TabsTrigger value="dns">DNS</TabsTrigger>
              <TabsTrigger value="ssl">SSL</TabsTrigger>
              <TabsTrigger value="network">Network</TabsTrigger>
              <TabsTrigger value="threat">Threats</TabsTrigger>
            </TabsList>

            <TabsContent value="overview">{OverviewTab()}</TabsContent>
            <TabsContent value="whois">{WhoisTab()}</TabsContent>
            <TabsContent value="dns">{DNSTab()}</TabsContent>
            <TabsContent value="ssl">{SSLTab()}</TabsContent>
            <TabsContent value="network">{NetworkTab()}</TabsContent>
            <TabsContent value="threat">{ThreatTab()}</TabsContent>
          </Tabs>
        </div>
      </div>
    </div>
  );
};

export default ComprehensiveScanResults;