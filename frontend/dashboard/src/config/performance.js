// Performance configuration for CyberGuardian Dashboard
export const PERFORMANCE_CONFIG = {
  // API Configuration
  API_TIMEOUT: 120000, // 120 seconds (2 minutes) - Increased for comprehensive scans
  API_RETRY_COUNT: 2,
  API_CACHE_DURATION: 5 * 60 * 1000, // 5 minutes
  
  // Component Configuration
  DEBOUNCE_DELAY: 300, // milliseconds
  VIRTUAL_LIST_THRESHOLD: 100, // items
  LAZY_LOAD_THRESHOLD: 10, // items
  
  // Chart Configuration
  CHART_UPDATE_INTERVAL: 30000, // 30 seconds
  MAX_DATA_POINTS: 50,
  
  // Image Configuration
  IMAGE_LAZY_LOAD: true,
  IMAGE_PLACEHOLDER: 'data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iMjQiIGhlaWdodD0iMjQiIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0ibm9uZSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj4KPHJlY3Qgd2lkdGg9IjI0IiBoZWlnaHQ9IjI0IiBmaWxsPSIjZjNmNGY2Ii8+Cjwvc3ZnPgo=',
  
  // Bundle Configuration
  CHUNK_SIZE_LIMIT: 500000, // 500KB
  PRELOAD_CRITICAL_RESOURCES: true
};

// Performance monitoring
export const performanceMonitor = {
  startTime: performance.now(),
  
  mark(name) {
    performance.mark(name);
  },
  
  measure(name, startMark, endMark) {
    try {
      performance.measure(name, startMark, endMark);
      const measures = performance.getEntriesByName(name);
      const lastMeasure = measures[measures.length - 1];
      console.log(`⚡ ${name}: ${lastMeasure.duration.toFixed(2)}ms`);
    } catch (error) {
      console.warn('Performance measurement failed:', error);
    }
  },
  
  logPageLoad() {
    window.addEventListener('load', () => {
      const loadTime = performance.now() - this.startTime;
      console.log(`📊 Page Load Time: ${loadTime.toFixed(2)}ms`);
    });
  }
};

// Initialize performance monitoring
performanceMonitor.logPageLoad();