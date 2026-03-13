import React, { useState, useEffect } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { Shield, Eye, EyeOff, Lock, Mail, User, AlertCircle, CheckCircle, Check, X } from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';

const CyberAuthPage = () => {
  const navigate = useNavigate();
  const location = useLocation();
  const { login, signUp } = useAuth();
  
  const [isLogin, setIsLogin] = useState(true);
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [formData, setFormData] = useState({
    email: '',
    password: '',
    confirmPassword: '',
    fullName: ''
  });
  const [errors, setErrors] = useState({});
  const [isLoading, setIsLoading] = useState(false);
  const [authMessage, setAuthMessage] = useState({ type: '', text: '' });

  // Handle query parameter for signup mode
  useEffect(() => {
    const searchParams = new URLSearchParams(location.search);
    if (searchParams.get('signup') === 'true') {
      setIsLogin(false);
    }
  }, [location]);

  const handleInputChange = (e) => {
    const { name, value } = e.target;
    setFormData(prev => ({
      ...prev,
      [name]: value
    }));
    if (errors[name]) {
      setErrors(prev => ({
        ...prev,
        [name]: ''
      }));
    }
  };

  // Enhanced password validation function
  const validatePassword = (password) => {
    const errors = [];
    
    if (password.length < 8) {
      errors.push('at least 8 characters');
    }
    if (!/[a-z]/.test(password)) {
      errors.push('lowercase letters (a-z)');
    }
    if (!/[A-Z]/.test(password)) {
      errors.push('uppercase letters (A-Z)');
    }
    if (!/\d/.test(password)) {
      errors.push('numbers (0-9)');
    }
    if (!/[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?~`]/.test(password)) {
      errors.push('special symbols (!@#$%^&*)');
    }
    
    return errors;
  };

  // Password requirements checker
  const getPasswordRequirements = (password) => {
    return [
      {
        label: 'At least 8 characters',
        met: password.length >= 8
      },
      {
        label: 'Lowercase letters (a-z)',
        met: /[a-z]/.test(password)
      },
      {
        label: 'Uppercase letters (A-Z)',
        met: /[A-Z]/.test(password)
      },
      {
        label: 'Numbers (0-9)',
        met: /\d/.test(password)
      },
      {
        label: 'Special symbols (!@#$%^&*)',
        met: /[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?~`]/.test(password)
      }
    ];
  };

  // Calculate password strength
  const getPasswordStrength = (password) => {
    const requirements = getPasswordRequirements(password);
    const metRequirements = requirements.filter(req => req.met).length;
    
    if (password.length === 0) return { strength: 0, label: '', color: '' };
    if (metRequirements <= 2) return { strength: 25, label: 'Weak', color: 'bg-red-500' };
    if (metRequirements === 3) return { strength: 50, label: 'Fair', color: 'bg-yellow-500' };
    if (metRequirements === 4) return { strength: 75, label: 'Good', color: 'bg-blue-500' };
    if (metRequirements === 5) return { strength: 100, label: 'Strong', color: 'bg-green-500' };
    
    return { strength: 0, label: '', color: '' };
  };

  const validateForm = () => {
    const newErrors = {};
    
    // Email validation
    if (!formData.email) {
      newErrors.email = 'Email is required';
    } else if (!/\S+@\S+\.\S+/.test(formData.email)) {
      newErrors.email = 'Email format is invalid';
    }
    
    // Password validation
    if (!formData.password) {
      newErrors.password = 'Password is required';
    } else {
      const passwordErrors = validatePassword(formData.password);
      if (passwordErrors.length > 0) {
        newErrors.password = `Password must contain ${passwordErrors.join(', ')}`;
      }
    }
    
    // Sign up specific validations
    if (!isLogin) {
      if (!formData.fullName) {
        newErrors.fullName = 'Full name is required';
      }
      if (!formData.confirmPassword) {
        newErrors.confirmPassword = 'Please confirm your password';
      } else if (formData.password !== formData.confirmPassword) {
        newErrors.confirmPassword = 'Passwords do not match';
      }
    }
    
    setErrors(newErrors);
    return Object.keys(newErrors).length === 0;
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!validateForm()) return;
    
    setIsLoading(true);
    setAuthMessage({ type: '', text: '' });
    
    try {
      if (isLogin) {
        // Handle login
        const { data, error } = await login(formData.email, formData.password);
        
        if (error) {
          let errorMessage = 'Failed to login. Please check your credentials.';
          
          // Handle specific authentication errors
          if (error.message.toLowerCase().includes('invalid') && error.message.toLowerCase().includes('password')) {
            errorMessage = 'Invalid password. Please ensure your password meets all security requirements.';
          } else if (error.message.toLowerCase().includes('email')) {
            errorMessage = 'Invalid email address or user not found.';
          } else if (error.message) {
            errorMessage = error.message;
          }
          
          setAuthMessage({ 
            type: 'error', 
            text: errorMessage
          });
          return;
        }
        
        if (data?.user) {
          setAuthMessage({ type: 'success', text: 'Welcome back! Redirecting to dashboard...' });
          setTimeout(() => navigate('/dashboard'), 1500);
        }
      } else {
        // Handle sign up
        const { data, error } = await signUp(formData.email, formData.password, formData.fullName);
        
        if (error) {
          let errorMessage = 'Failed to create account. Please try again.';
          
          // Handle specific signup errors
          if (error.message.toLowerCase().includes('password')) {
            errorMessage = 'Password does not meet security requirements. Please ensure it contains uppercase, lowercase, numbers, and special characters.';
          } else if (error.message.toLowerCase().includes('email')) {
            if (error.message.toLowerCase().includes('already') || error.message.toLowerCase().includes('exists')) {
              errorMessage = 'An account with this email already exists. Please login instead.';
            } else {
              errorMessage = 'Invalid email address format.';
            }
          } else if (error.message.toLowerCase().includes('weak')) {
            errorMessage = 'Password is too weak. Please create a stronger password with uppercase, lowercase, numbers, and special characters.';
          } else if (error.message) {
            errorMessage = error.message;
          }
          
          setAuthMessage({ 
            type: 'error', 
            text: errorMessage
          });
          return;
        }
        
        if (data?.user) {
          setAuthMessage({ type: 'success', text: 'Account created successfully! Logging you in...' });
          setTimeout(() => navigate('/dashboard'), 1500);
        }
      }
    } catch (error) {
      setAuthMessage({ 
        type: 'error', 
        text: error.message || 'An unexpected error occurred. Please try again.' 
      });
      console.error('Auth error:', error);
    } finally {
      setIsLoading(false);
    }
  };

  const toggleMode = () => {
    setIsLogin(!isLogin);
    setFormData({
      email: '',
      password: '',
      confirmPassword: '',
      fullName: ''
    });
    setErrors({});
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-gray-900 via-blue-900 to-purple-900 flex items-center justify-center p-4">
      <div className="absolute inset-0 overflow-hidden">
        <div className="absolute -top-40 -right-40 w-80 h-80 bg-blue-500 rounded-full opacity-20 animate-pulse"></div>
        <div className="absolute -bottom-40 -left-40 w-80 h-80 bg-purple-500 rounded-full opacity-20 animate-pulse animation-delay-2000"></div>
        <div className="absolute top-1/2 left-1/2 w-60 h-60 bg-cyan-500 rounded-full opacity-10 animate-ping animation-delay-1000"></div>
      </div>
      <div className="relative w-full max-w-md">
        <div className="bg-gray-800/80 backdrop-blur-xl rounded-2xl shadow-2xl border border-gray-700/50 p-8 transform transition-all duration-500 hover:scale-105">
          <div className="text-center mb-8">
            <div className="inline-flex items-center justify-center w-16 h-16 bg-gradient-to-r from-blue-500 to-purple-600 rounded-full mb-4 animate-bounce">
              <Shield className="w-8 h-8 text-white" />
            </div>
            <h1 className="text-3xl font-bold text-white mb-2">
              CyberScan Pro
            </h1>
            <p className="text-gray-400">
              {isLogin ? 'Welcome back, security expert!' : 'Join the cybersecurity revolution'}
            </p>
          </div>
          <div className="flex mb-6 bg-gray-700/50 rounded-lg p-1">
            <button
              onClick={() => setIsLogin(true)}
              className={`flex-1 py-2 px-4 rounded-md text-sm font-medium transition-all duration-300 ${
                isLogin 
                  ? 'bg-blue-600 text-white shadow-lg' 
                  : 'text-gray-300 hover:text-white'
              }`}
            >
              Login
            </button>
            <button
              onClick={() => setIsLogin(false)}
              className={`flex-1 py-2 px-4 rounded-md text-sm font-medium transition-all duration-300 ${
                !isLogin 
                  ? 'bg-blue-600 text-white shadow-lg' 
                  : 'text-gray-300 hover:text-white'
              }`}
            >
              Sign Up
            </button>
          </div>
          
          {/* Auth Message */}
          {authMessage.text && (
            <div className={`p-4 rounded-lg border ${
              authMessage.type === 'error' 
                ? 'bg-red-900/20 border-red-500/50 text-red-300'
                : authMessage.type === 'success'
                ? 'bg-green-900/20 border-green-500/50 text-green-300'
                : 'bg-blue-900/20 border-blue-500/50 text-blue-300'
            }`}>
              <div className="flex items-center">
                {authMessage.type === 'error' && <AlertCircle className="w-5 h-5 mr-2" />}
                {authMessage.type === 'success' && <CheckCircle className="w-5 h-5 mr-2" />}
                {authMessage.type === 'info' && <AlertCircle className="w-5 h-5 mr-2" />}
                <span className="text-sm font-medium">{authMessage.text}</span>
              </div>
            </div>
          )}
          
          <form className="space-y-5" onSubmit={handleSubmit}>
            <div className={`transform transition-all duration-500 ${
              isLogin ? 'opacity-0 max-h-0 overflow-hidden' : 'opacity-100 max-h-20'
            }`}>
              <div className="relative">
                <User className="absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400 w-5 h-5" />
                <input
                  type="text"
                  name="fullName"
                  value={formData.fullName}
                  onChange={handleInputChange}
                  placeholder="Full Name"
                  className={`w-full pl-12 pr-4 py-3 bg-gray-700/50 border rounded-lg text-white placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent transition-all duration-300 ${
                    errors.fullName ? 'border-red-500' : 'border-gray-600'
                  }`}
                />
                {errors.fullName && (
                  <div className="flex items-center mt-1 text-red-400 text-sm">
                    <AlertCircle className="w-4 h-4 mr-1" />
                    {errors.fullName}
                  </div>
                )}
              </div>
            </div>
            <div className="relative">
              <Mail className="absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400 w-5 h-5" />
              <input
                type="email"
                name="email"
                value={formData.email}
                onChange={handleInputChange}
                placeholder="Email Address"
                className={`w-full pl-12 pr-4 py-3 bg-gray-700/50 border rounded-lg text-white placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent transition-all duration-300 ${
                  errors.email ? 'border-red-500' : 'border-gray-600'
                }`}
              />
              {errors.email && (
                <div className="flex items-center mt-1 text-red-400 text-sm">
                  <AlertCircle className="w-4 h-4 mr-1" />
                  {errors.email}
                </div>
              )}
            </div>
            <div className="space-y-3">
              <div className="relative">
                <Lock className="absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400 w-5 h-5 z-20" />
                <input
                  type={showPassword ? 'text' : 'password'}
                  name="password"
                  value={formData.password}
                  onChange={handleInputChange}
                  placeholder="Password"
                  className={`w-full pl-12 pr-12 py-3 bg-gray-700/50 border rounded-lg text-white placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent transition-all duration-300 relative z-10 ${
                    errors.password ? 'border-red-500' : 'border-gray-600'
                  }`}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-3 top-1/2 transform -translate-y-1/2 text-gray-400 hover:text-white transition-colors z-20"
                >
                  {showPassword ? <EyeOff className="w-5 h-5" /> : <Eye className="w-5 h-5" />}
                </button>
                {errors.password && (
                  <div className="flex items-center mt-1 text-red-400 text-sm">
                    <AlertCircle className="w-4 h-4 mr-1" />
                    {errors.password}
                  </div>
                )}
              </div>
              
              {/* Password Strength Meter */}
              {(!isLogin && formData.password.length > 0) && (
                <div className="mt-3 mb-2">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-xs text-gray-400 font-medium">Password Strength</span>
                    <span className={`text-xs font-semibold ${
                      getPasswordStrength(formData.password).label === 'Weak' ? 'text-red-400' :
                      getPasswordStrength(formData.password).label === 'Fair' ? 'text-yellow-400' :
                      getPasswordStrength(formData.password).label === 'Good' ? 'text-blue-400' :
                      getPasswordStrength(formData.password).label === 'Strong' ? 'text-green-400' : 'text-gray-400'
                    }`}>
                      {getPasswordStrength(formData.password).label}
                    </span>
                  </div>
                  <div className="w-full bg-gray-700 rounded-full h-2 shadow-inner">
                    <div 
                      className={`h-2 rounded-full transition-all duration-500 ease-out ${getPasswordStrength(formData.password).color}`}
                      style={{ width: `${getPasswordStrength(formData.password).strength}%` }}
                    ></div>
                  </div>
                </div>
              )}
              
              {/* Password Requirements Display */}
              {(!isLogin || formData.password.length > 0) && (
                <div className="p-4 bg-gray-800/50 rounded-lg border border-gray-600/50">
                  <div className="flex items-center text-xs font-medium text-gray-300 mb-3">
                    <Shield className="w-4 h-4 mr-2 text-blue-400" />
                    Password Requirements:
                  </div>
                  <div className="space-y-2">
                    {getPasswordRequirements(formData.password).map((requirement, index) => (
                      <div key={index} className="flex items-center text-xs pl-1">
                        {requirement.met ? (
                          <Check className="w-3 h-3 mr-3 text-green-400 flex-shrink-0" />
                        ) : (
                          <X className="w-3 h-3 mr-3 text-red-400 flex-shrink-0" />
                        )}
                        <span className={`${requirement.met ? 'text-green-400' : 'text-red-400'} leading-relaxed`}>
                          {requirement.label}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
            <div className={`transform transition-all duration-500 ${
              isLogin ? 'opacity-0 max-h-0 overflow-hidden' : 'opacity-100 max-h-20'
            }`}>
              <div className="relative">
                <Lock className="absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400 w-5 h-5" />
                <input
                  type={showConfirmPassword ? 'text' : 'password'}
                  name="confirmPassword"
                  value={formData.confirmPassword}
                  onChange={handleInputChange}
                  placeholder="Confirm Password"
                  className={`w-full pl-12 pr-12 py-3 bg-gray-700/50 border rounded-lg text-white placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent transition-all duration-300 ${
                    errors.confirmPassword ? 'border-red-500' : 'border-gray-600'
                  }`}
                />
                <button
                  type="button"
                  onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                  className="absolute right-3 top-1/2 transform -translate-y-1/2 text-gray-400 hover:text-white transition-colors"
                >
                  {showConfirmPassword ? <EyeOff className="w-5 h-5" /> : <Eye className="w-5 h-5" />}
                </button>
                {errors.confirmPassword && (
                  <div className="flex items-center mt-1 text-red-400 text-sm">
                    <AlertCircle className="w-4 h-4 mr-1" />
                    {errors.confirmPassword}
                  </div>
                )}
              </div>
            </div>
            {isLogin && (
              <div className="flex justify-end">
                <button
                  type="button"
                  className="text-sm text-blue-400 hover:text-blue-300 transition-colors"
                >
                  Forgot Password?
                </button>
              </div>
            )}
            <button
              type="submit"
              disabled={isLoading}
              className={`w-full py-3 px-4 rounded-lg font-medium transition-all duration-300 transform hover:scale-105 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:ring-offset-2 focus:ring-offset-gray-800 ${
                isLoading
                  ? 'bg-gray-600 cursor-not-allowed'
                  : 'bg-gradient-to-r from-blue-600 to-purple-600 hover:from-blue-700 hover:to-purple-700 text-white shadow-lg'
              }`}
            >
              {isLoading ? (
                <div className="flex items-center justify-center">
                  <div className="animate-spin rounded-full h-5 w-5 border-b-2 border-white mr-2"></div>
                  Processing...
                </div>
              ) : (
                <div className="flex items-center justify-center">
                  {isLogin ? 'Login' : 'Create Account'}
                  <CheckCircle className="w-5 h-5 ml-2" />
                </div>
              )}
            </button>
            <div className="text-center">
              <p className="text-gray-400">
                {isLogin ? "Don't have an account?" : "Already have an account?"}
                <button
                  type="button"
                  onClick={toggleMode}
                  className="ml-2 text-blue-400 hover:text-blue-300 font-medium transition-colors"
                >
                  {isLogin ? 'Sign Up' : 'Login'}
                </button>
              </p>
            </div>
          </form>
        </div>
        <div className="text-center mt-6">
          <div className="inline-flex items-center text-sm text-gray-400">
            <Shield className="w-4 h-4 mr-2" />
            Secured with enterprise-grade encryption
          </div>
        </div>
      </div>
      <style jsx>{`
        .animation-delay-1000 {
          animation-delay: 1s;
        }
        .animation-delay-2000 {
          animation-delay: 2s;
        }
        @keyframes bounce {
          0%, 100% {
            transform: translateY(-25%);
            animation-timing-function: cubic-bezier(0.8, 0, 1, 1);
          }
          50% {
            transform: translateY(0);
            animation-timing-function: cubic-bezier(0, 0, 0.2, 1);
          }
        }
      `}</style>
    </div>
  );
};

export default CyberAuthPage;
