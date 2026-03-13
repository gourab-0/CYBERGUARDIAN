import React, { useState, useEffect } from 'react';
import apiService from '../services/api';
import { Card, CardContent, CardHeader, CardTitle } from './ui/card';
import { Badge } from './ui/badge';
import { Shield, CheckCircle, XCircle, Database, Server, Activity } from 'lucide-react';

const LocalDatabaseDebugger = () => {
  const [status, setStatus] = useState({
    api: 'checking',
    auth: 'checking',
    database: 'checking'
  });
  const [details, setDetails] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const checkSystems = async () => {
      setLoading(true);
      const newStatus = { ...status };
      
      try {
        // 1. Check API Health
        const health = await apiService.healthCheck();
        newStatus.api = health.success ? 'online' : 'error';
        
        // 2. Check Auth Status
        try {
          const userResponse = await apiService.getCurrentUser();
          newStatus.auth = userResponse.user ? 'authenticated' : 'not-authenticated';
        } catch (e) {
          newStatus.auth = 'not-authenticated';
        }
        
        // 3. Check Database Connectivity via Dashboard Data
        try {
          const dashboard = await apiService.getDashboardData();
          newStatus.database = dashboard.success ? 'connected' : 'error';
          setDetails(dashboard.data);
        } catch (e) {
          newStatus.database = 'error';
        }
        
      } catch (error) {
        console.error('Debugger check failed:', error);
        newStatus.api = 'offline';
      }
      
      setStatus(newStatus);
      setLoading(false);
    };

    checkSystems();
  }, []);

  const StatusBadge = ({ type }) => {
    switch (type) {
      case 'online':
      case 'authenticated':
      case 'connected':
        return <Badge className="bg-green-500 hover:bg-green-600 text-white flex items-center gap-1"><CheckCircle className="w-3 h-3" /> {type.toUpperCase()}</Badge>;
      case 'not-authenticated':
        return <Badge className="bg-yellow-500 hover:bg-yellow-600 text-white flex items-center gap-1"><Activity className="w-3 h-3" /> GUEST MODE</Badge>;
      case 'offline':
      case 'error':
        return <Badge className="bg-red-500 hover:bg-red-600 text-white flex items-center gap-1"><XCircle className="w-3 h-3" /> {type.toUpperCase()}</Badge>;
      default:
        return <Badge className="bg-gray-500 text-white animate-pulse">CHECKING...</Badge>;
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 p-8">
      <div className="max-w-4xl mx-auto space-y-8">
        <div className="text-center">
          <h1 className="text-4xl font-bold text-cyan-400 mb-2">Local Infrastructure Debugger</h1>
          <p className="text-slate-400">Verifying Local API & Database Connectivity</p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <Card className="bg-slate-900 border-slate-800 text-white">
            <CardHeader className="pb-2">
              <CardTitle className="text-lg flex items-center gap-2">
                <Server className="w-5 h-5 text-blue-400" />
                Backend API
              </CardTitle>
            </CardHeader>
            <CardContent>
              <StatusBadge type={status.api} />
              <p className="text-xs text-slate-500 mt-2">Endpoint: {apiService.baseURL}</p>
            </CardContent>
          </Card>

          <Card className="bg-slate-900 border-slate-800 text-white">
            <CardHeader className="pb-2">
              <CardTitle className="text-lg flex items-center gap-2">
                <Shield className="w-5 h-5 text-purple-400" />
                Auth Engine
              </CardTitle>
            </CardHeader>
            <CardContent>
              <StatusBadge type={status.auth} />
              <p className="text-xs text-slate-500 mt-2">Mode: Local JWT (Bearer)</p>
            </CardContent>
          </Card>

          <Card className="bg-slate-900 border-slate-800 text-white">
            <CardHeader className="pb-2">
              <CardTitle className="text-lg flex items-center gap-2">
                <Database className="w-5 h-5 text-green-400" />
                Local SQLite
              </CardTitle>
            </CardHeader>
            <CardContent>
              <StatusBadge type={status.database} />
              <p className="text-xs text-slate-500 mt-2">Provider: local_database.py</p>
            </CardContent>
          </Card>
        </div>

        {details && (
          <Card className="bg-slate-900 border-slate-800 text-white">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Database className="w-5 h-5 text-cyan-400" />
                Database Statistics
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div className="p-4 bg-slate-800 rounded-lg">
                  <div className="text-2xl font-bold">{details.stats?.total_scans || 0}</div>
                  <div className="text-xs text-slate-400">Total Scans</div>
                </div>
                <div className="p-4 bg-slate-800 rounded-lg">
                  <div className="text-2xl font-bold text-red-400">{details.stats?.threats_detected || 0}</div>
                  <div className="text-xs text-slate-400">Threats Found</div>
                </div>
                <div className="p-4 bg-slate-800 rounded-lg">
                  <div className="text-2xl font-bold text-orange-400">{details.stats?.vulnerabilities || 0}</div>
                  <div className="text-xs text-slate-400">Vulnerabilities</div>
                </div>
                <div className="p-4 bg-slate-800 rounded-lg">
                  <div className="text-2xl font-bold text-blue-400">{details.reports?.length || 0}</div>
                  <div className="text-xs text-slate-400">Reports Saved</div>
                </div>
              </div>
            </CardContent>
          </Card>
        )}

        {!loading && status.api === 'offline' && (
          <div className="p-6 bg-red-900/20 border border-red-500 rounded-xl text-center">
            <h3 className="text-xl font-bold text-red-400 mb-2">Backend Connection Failed</h3>
            <p className="text-slate-300 mb-4">Make sure your Flask server is running at {apiService.baseURL}</p>
            <code className="block bg-black p-4 rounded-lg text-green-400 text-sm">
              cd backend && python app.py
            </code>
          </div>
        )}
      </div>
    </div>
  );
};

export default LocalDatabaseDebugger;
