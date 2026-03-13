import React, { createContext, useContext, useEffect, useState } from 'react'
import apiService from '../services/api'

// Create auth context
const AuthContext = createContext({
  user: null,
  loading: true,
  signUp: async () => {},
  login: async () => {},
  signOut: async () => {},
  resetPassword: async () => {},
  isAuthenticated: false,
  userFullName: 'User',
  lastActivity: Date.now(),
  updateLastActivity: () => {}
})

// Custom hook to use auth context
export const useAuth = () => {
  const context = useContext(AuthContext)
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider')
  }
  return context
}

// Auth provider component
export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(null)
  const [loading, setLoading] = useState(true)
  const [lastActivity, setLastActivity] = useState(Date.now())

  // Update last activity
  const updateLastActivity = () => {
    setLastActivity(Date.now())
    localStorage.setItem('lastActivity', Date.now().toString())
  }

  // Check for inactivity and auto-logout after 24 hours
  const checkInactivity = async () => {
    const storedLastActivity = localStorage.getItem('lastActivity')
    const lastActivityTime = storedLastActivity ? parseInt(storedLastActivity) : Date.now()
    const inactivityDuration = Date.now() - lastActivityTime
    const twentyFourHours = 24 * 60 * 60 * 1000 // 24 hours in milliseconds
    
    if (user && inactivityDuration > twentyFourHours) {
      console.log('Auto-logout due to 24 hour inactivity')
      await signOut()
      alert('You have been automatically logged out due to 24 hours of inactivity.')
    }
  }

  useEffect(() => {
    // Check if user is logged in on mount
    const checkAuth = async () => {
      const token = apiService.getToken()
      if (token) {
        try {
          const response = await apiService.getCurrentUser()
          if (response.user) {
            setUser(response.user)
            updateLastActivity()
          } else {
            apiService.setToken(null)
          }
        } catch (error) {
          console.error('Initial auth check failed:', error)
          apiService.setToken(null)
        }
      }
      setLoading(false)
    }

    checkAuth()

    // Set up activity tracking
    const activityEvents = ['mousedown', 'mousemove', 'keypress', 'scroll', 'touchstart', 'click']
    const handleActivity = () => {
      if (user) {
        updateLastActivity()
      }
    }

    // Add event listeners for user activity
    activityEvents.forEach(event => {
      document.addEventListener(event, handleActivity, true)
    })

    // Set up inactivity check interval (check every hour)
    const inactivityInterval = setInterval(checkInactivity, 60 * 60 * 1000)

    // Cleanup on unmount
    return () => {
      activityEvents.forEach(event => {
        document.removeEventListener(event, handleActivity, true)
      })
      clearInterval(inactivityInterval)
    }
  }, [user])

  // Sign up function
  const signUp = async (email, password, fullName) => {
    try {
      setLoading(true)
      const data = await apiService.register(email, password, fullName)
      setUser(data.user)
      updateLastActivity()
      return { data, error: null }
    } catch (error) {
      console.error('Sign up error:', error)
      return { data: null, error }
    } finally {
      setLoading(false)
    }
  }

  // Login function
  const login = async (email, password) => {
    try {
      setLoading(true)
      const data = await apiService.login(email, password)
      setUser(data.user)
      updateLastActivity()
      return { data, error: null }
    } catch (error) {
      console.error('Login error:', error)
      return { data: null, error }
    } finally {
      setLoading(false)
    }
  }

  // Sign out function
  const signOut = async () => {
    try {
      setLoading(true)
      await apiService.logout()
      setUser(null)
      localStorage.removeItem('lastActivity')
      return { error: null }
    } catch (error) {
      console.error('Sign out error:', error)
      return { error }
    } finally {
      setLoading(false)
    }
  }

  // Reset password function (Stub for local mode)
  const resetPassword = async (email) => {
    console.log('Password reset requested for:', email)
    return { data: { message: 'Password reset not implemented in local mode' }, error: null }
  }

  // User display name
  const userDisplayName = user?.full_name || user?.email?.split('@')[0] || 'User';

  // Context value
  const value = {
    user,
    loading,
    signUp,
    login,
    signOut,
    resetPassword,
    isAuthenticated: !!user,
    userFullName: userDisplayName,
    lastActivity,
    updateLastActivity
  }

  return (
    <AuthContext.Provider value={value}>
      {children}
    </AuthContext.Provider>
  )
}

export default AuthContext
