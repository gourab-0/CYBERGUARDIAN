/**
 * CyberGuardian Frontend API Service
 * Handles all communication with the backend API
 * Enhanced with caching and performance optimizations
 */

import { PERFORMANCE_CONFIG } from '../config/performance';

const API_BASE_URL = process.env.REACT_APP_API_URL || 'http://localhost:5000/api';

// Simple in-memory cache
class APICache {
  constructor() {
    this.cache = new Map();
  }

  set(key, data, ttl = PERFORMANCE_CONFIG.API_CACHE_DURATION) {
    const expiry = Date.now() + ttl;
    this.cache.set(key, { data, expiry });
  }

  get(key) {
    const cached = this.cache.get(key);
    if (!cached) return null;
    
    if (Date.now() > cached.expiry) {
      this.cache.delete(key);
      return null;
    }
    
    return cached.data;
  }

  clear() {
    this.cache.clear();
  }
}

class APIError extends Error {
  constructor(message, status, type) {
    super(message);
    this.name = 'APIError';
    this.status = status;
    this.type = type;
  }
}

class APIService {
  constructor() {
    this.baseURL = API_BASE_URL;
    this.cache = new APICache();
    this.requestCount = 0;
    this.abortControllers = new Map();
  }

  /**
   * Get auth token from local storage
   */
  getToken() {
    return localStorage.getItem('auth_token');
  }

  /**
   * Set auth token in local storage
   */
  setToken(token) {
    if (token) {
      localStorage.setItem('auth_token', token);
    } else {
      localStorage.removeItem('auth_token');
    }
  }

  /**
   * Create abort controller for request cancellation
   */
  createAbortController(key) {
    // Cancel previous request if exists
    if (this.abortControllers.has(key)) {
      this.abortControllers.get(key).abort();
    }
    
    const controller = new AbortController();
    this.abortControllers.set(key, controller);
    return controller;
  }

  /**
   * Make HTTP request with error handling, caching, and timeout
   */
  async request(endpoint, options = {}) {
    const url = endpoint.startsWith('http') ? endpoint : `${this.baseURL}${endpoint}`;
    const cacheKey = `${options.method || 'GET'}_${endpoint}_${JSON.stringify(options.body || '')}`;
    
    // Check cache for GET requests
    if ((options.method || 'GET') === 'GET' && !options.skipCache) {
      const cachedData = this.cache.get(cacheKey);
      if (cachedData) {
        console.log('📦 Cache hit for:', endpoint);
        return cachedData;
      }
    }
    
    const controller = this.createAbortController(cacheKey);
    
    const token = this.getToken();
    const config = {
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { 'Authorization': `Bearer ${token}` } : {}),
        ...options.headers,
      },
      signal: controller.signal,
      timeout: options.timeout || PERFORMANCE_CONFIG.API_TIMEOUT,
      ...options,
    };

    const startTime = performance.now();
    this.requestCount++;

    try {
      const response = await Promise.race([
        fetch(url, config),
        new Promise((_, reject) => 
          setTimeout(() => reject(new Error('Request timeout')), config.timeout)
        )
      ]);
      
      const data = await response.json();
      const endTime = performance.now();
      
      console.log(`🚀 API ${endpoint}: ${(endTime - startTime).toFixed(2)}ms`);

      if (!response.ok) {
        throw new APIError(
          data.error?.message || data.error || 'Request failed',
          response.status,
          data.error?.type || 'RequestError'
        );
      }

      // Cache successful GET requests
      if ((options.method || 'GET') === 'GET' && !options.skipCache) {
        this.cache.set(cacheKey, data);
      }

      this.abortControllers.delete(cacheKey);
      return data;
    } catch (error) {
      this.abortControllers.delete(cacheKey);
      
      if (error.name === 'AbortError') {
        throw new APIError('Request cancelled', 0, 'AbortError');
      }
      
      if (error instanceof APIError) {
        throw error;
      }
      
      // Network or parsing error
      throw new APIError(
        error.message || 'Network error',
        0,
        'NetworkError'
      );
    }
  }

  /**
   * GET request
   */
  async get(endpoint) {
    return this.request(endpoint, { method: 'GET' });
  }

  /**
   * POST request
   */
  async post(endpoint, data) {
    return this.request(endpoint, {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  /**
   * Auth API
   */
  async register(email, password, fullName) {
    const data = await this.post('/auth/register', { email, password, full_name: fullName });
    if (data.access_token) {
      this.setToken(data.access_token);
    }
    return data;
  }

  async login(email, password) {
    const data = await this.post('/auth/login', { email, password });
    if (data.access_token) {
      this.setToken(data.access_token);
    }
    return data;
  }

  async logout() {
    this.setToken(null);
    this.cache.clear();
  }

  async getCurrentUser() {
    return await this.get('/auth/me');
  }

  /**
   * Dashboard Data
   */
  async getDashboardData() {
    return await this.get('/dashboard/data');
  }

  /**
   * Save Scan Result
   */
  async saveScanResult(type, data) {
    return await this.post('/scan/save', { type, data });
  }

  /**
   * Get Security Reports
   */
  async getSecurityReports() {
    return await this.get('/reports');
  }

  /**
   * Health check
   */
  async healthCheck() {
    try {
      return await this.get('/health');
    } catch (error) {
      console.error('Health check failed:', error);
      throw error;
    }
  }

  /**
   * Phishing Detection API
   */
  async scanPhishing(url) {
    try {
      console.log('Starting phishing scan for:', url);
      return await this.post('/phishing/scan', { url });
    } catch (error) {
      console.error('Phishing scan failed:', error);
      throw error;
    }
  }

  /**
   * Threat Detection API
   */
  async scanThreat(target) {
    try {
      console.log('Starting threat scan for:', target);
      return await this.post('/threat/scan', { target });
    } catch (error) {
      console.error('Threat scan failed:', error);
      throw error;
    }
  }

  /**
   * Vulnerability Scanning API
   */
  async scanVulnerability(url, options = {}) {
    try {
      console.log('Starting vulnerability scan for:', url, 'with options:', options);
      const payload = { 
        url,
        types: options.tools || ['all'],
        ...options
      };
      // Use extended timeout for vulnerability scans (2 minutes)
      return await this.request('/vulnerability/scan', {
        method: 'POST',
        body: JSON.stringify(payload),
        timeout: 120000 // 2 minutes for vulnerability scans
      });
    } catch (error) {
      console.error('Vulnerability scan failed:', error);
      throw error;
    }
  }

  /**
   * Get scan result by ID
   */
  async getScanResult(scanId) {
    try {
      return await this.get(`/scan/${scanId}`);
    } catch (error) {
      console.error('Failed to get scan result:', error);
      throw error;
    }
  }

  /**
   * Get scan history
   */
  async getScanHistory() {
    try {
      return await this.get('/scan/history');
    } catch (error) {
      console.error('Failed to get scan history:', error);
      throw error;
    }
  }

  /**
   * Get dashboard statistics
   */
  async getStatistics() {
    try {
      return await this.get('/statistics');
    } catch (error) {
      console.error('Failed to get statistics:', error);
      throw error;
    }
  }

  /**
   * Comprehensive Security Scan API
   * Includes WHOIS, DNS, SSL, geolocation, and threat intelligence
   */
  async comprehensiveScan(url) {
    try {
      console.log('Starting comprehensive scan for:', url);
      // Use extended timeout for comprehensive scans (3 minutes)
      return await this.request('/comprehensive/scan', {
        method: 'POST',
        body: JSON.stringify({ url }),
        timeout: 180000 // 3 minutes for comprehensive scans
      });
    } catch (error) {
      console.error('Comprehensive scan failed:', error);
      throw error;
    }
  }

  /**
   * Poll for scan completion
   */
  async pollScanResult(scanId, maxAttempts = 30, interval = 2000) {
    let attempts = 0;
    
    return new Promise((resolve, reject) => {
      const poll = async () => {
        try {
          const response = await this.getScanResult(scanId);
          const result = response.data;
          
          if (result.status === 'completed') {
            resolve(result);
          } else if (result.status === 'failed') {
            reject(new APIError(result.error || 'Scan failed', 500, 'ScanFailed'));
          } else if (attempts >= maxAttempts) {
            reject(new APIError('Scan timeout', 408, 'Timeout'));
          } else {
            attempts++;
            setTimeout(poll, interval);
          }
        } catch (error) {
          reject(error);
        }
      };
      
      poll();
    });
  }
}

// Create singleton instance
const apiService = new APIService();

// Export both the class and the instance
export { APIService, APIError };
export default apiService;