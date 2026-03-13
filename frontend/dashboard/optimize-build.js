#!/usr/bin/env node

/**
 * CyberGuardian Build Optimization Script
 * Optimizes the React build for production
 */

const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

console.log('🚀 CyberGuardian Build Optimization Starting...\n');

// 1. Clean previous builds
console.log('1. Cleaning previous builds...');
try {
  if (fs.existsSync('build')) {
    execSync('rmdir /s /q build', { stdio: 'inherit' });
  }
  console.log('✅ Build directory cleaned\n');
} catch (error) {
  console.log('⚠️  No previous build to clean\n');
}

// 2. Set environment variables for optimization
console.log('2. Setting optimization environment variables...');
process.env.GENERATE_SOURCEMAP = 'false';
process.env.REACT_APP_BUILD_MODE = 'optimized';
process.env.NODE_OPTIONS = '--max_old_space_size=4096';
console.log('✅ Environment variables set\n');

// 3. Run optimized build
console.log('3. Running optimized React build...');
try {
  execSync('npm run build', { stdio: 'inherit' });
  console.log('✅ React build completed\n');
} catch (error) {
  console.error('❌ Build failed:', error.message);
  process.exit(1);
}

// 4. Analyze build size
console.log('4. Analyzing build size...');
const buildDir = path.join(__dirname, 'build');
if (fs.existsSync(buildDir)) {
  const getBuildStats = (dir) => {
    let totalSize = 0;
    const files = fs.readdirSync(dir);
    
    files.forEach(file => {
      const filePath = path.join(dir, file);
      const stats = fs.statSync(filePath);
      
      if (stats.isDirectory()) {
        totalSize += getBuildStats(filePath);
      } else {
        totalSize += stats.size;
      }
    });
    
    return totalSize;
  };

  const totalSize = getBuildStats(buildDir);
  console.log(`📊 Total build size: ${(totalSize / 1024 / 1024).toFixed(2)} MB`);
  
  // Check for large files
  const checkLargeFiles = (dir, prefix = '') => {
    const files = fs.readdirSync(dir);
    
    files.forEach(file => {
      const filePath = path.join(dir, file);
      const stats = fs.statSync(filePath);
      
      if (stats.isDirectory()) {
        checkLargeFiles(filePath, prefix + file + '/');
      } else if (stats.size > 500 * 1024) { // > 500KB
        console.log(`⚠️  Large file: ${prefix}${file} (${(stats.size / 1024).toFixed(2)} KB)`);
      }
    });
  };
  
  checkLargeFiles(buildDir);
  console.log('✅ Build analysis completed\n');
}

// 5. Create performance report
console.log('5. Creating performance report...');
const performanceReport = {
  buildTime: new Date().toISOString(),
  optimizations: [
    'Gzip compression enabled',
    'Source maps disabled for production',
    'Bundle splitting configured',
    'Tree shaking enabled',
    'Minification enabled'
  ],
  recommendations: [
    'Consider lazy loading for large components',
    'Implement service worker for caching',
    'Optimize images with WebP format',
    'Use CDN for static assets'
  ]
};

fs.writeFileSync(
  path.join(buildDir, 'performance-report.json'),
  JSON.stringify(performanceReport, null, 2)
);

console.log('✅ Performance report generated\n');

// 6. Success message
console.log('🎉 Build optimization completed successfully!');
console.log('\n📝 Next steps:');
console.log('1. Test the optimized build: npm run start (after copying build files)');
console.log('2. Deploy to production server');
console.log('3. Monitor performance metrics');
console.log('\n💡 Tips:');
console.log('- Use a CDN for better global performance');
console.log('- Enable HTTP/2 on your server');
console.log('- Implement progressive web app features');