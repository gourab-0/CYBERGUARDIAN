// \"use client\" - removed for React app

import { Home, Shield, AlertTriangle, Search, Zap, FileText, Info, LogOut, Lock } from "lucide-react"
import { Button } from "../ui/button"
import { Avatar, AvatarFallback, AvatarImage } from "../ui/avatar"
import { useAuth } from "../../contexts/AuthContext"
import { useNavigate } from "react-router-dom"

interface DashboardSidebarProps {
  activeTab: string
  onTabChange: (tab: string) => void
  isAuthenticated: boolean
  lockedFeatures: string[]
}

const menuItems = [
  { id: "home", icon: Home, label: "Home" },
  { id: "threat-detection", icon: Shield, label: "Threat Detection" },
  { id: "phishing-detector", icon: AlertTriangle, label: "Phishing Detector" },
  { id: "vulnerability-scanner", icon: Search, label: "Vulnerability Scanner" },
  { id: "full-scan", icon: Zap, label: "Full Scan" },
  { id: "about", icon: Info, label: "About" },
]

export function DashboardSidebar({ activeTab, onTabChange, isAuthenticated, lockedFeatures }: DashboardSidebarProps) {
  const authContext = useAuth()
  const { user, signOut, userFullName } = authContext
  const lastActivity = (authContext as any).lastActivity || Date.now()
  const navigate = useNavigate()
  
  const getTimeAgo = (timestamp: number) => {
    const now = Date.now()
    const diff = now - timestamp
    const minutes = Math.floor(diff / (1000 * 60))
    const hours = Math.floor(diff / (1000 * 60 * 60))
    
    if (hours > 0) {
      return `${hours}h ago`
    } else if (minutes > 0) {
      return `${minutes}m ago`
    } else {
      return 'Just now'
    }
  }
  
  const handleLogout = async () => {
    if (user) {
      await signOut()
      navigate('/auth')
    } else {
      navigate('/auth')
    }
  }
  
  return (
    <aside className="sidebar-fixed fixed left-0 top-16 bottom-0 w-64 bg-sidebar border-r border-sidebar-border z-40">
      <div className="p-4 pt-6">
        <div className="space-y-2">
          {menuItems.map((item) => {
            const isLocked = !isAuthenticated && lockedFeatures.includes(item.id)
            return (
              <Button
                key={item.id}
                variant={activeTab === item.id ? "secondary" : "ghost"}
                className={`w-full justify-start text-left relative ${
                  activeTab === item.id
                    ? "bg-sidebar-accent text-sidebar-accent-foreground"
                    : "text-sidebar-foreground hover:bg-sidebar-accent/50"
                } ${isLocked ? "opacity-60" : ""}`}
                onClick={() => onTabChange(item.id)}
              >
                <item.icon className="h-4 w-4 mr-3" />
                <span className="flex-1">{item.label}</span>
                {isLocked && (
                  <Lock className="h-3 w-3 text-red-400 ml-2" />
                )}
              </Button>
            )
          })}
        </div>
      </div>

      <div className="flex-shrink-0 p-4 border-t border-sidebar-border">
        <div className="flex items-center space-x-3 mb-3">
          <Avatar className="h-8 w-8">
            <AvatarImage src="/user-profile-illustration.png" alt="User" />
            <AvatarFallback>
              {isAuthenticated ? (userFullName?.charAt(0).toUpperCase() || "U") : "G"}
            </AvatarFallback>
          </Avatar>
          <div className="flex-1 min-w-0">
            <p className="text-sm font-medium text-sidebar-foreground truncate">
              {isAuthenticated ? (userFullName || "User") : "Guest User"}
            </p>
            <p className="text-xs text-sidebar-foreground/70 truncate">
              {isAuthenticated ? `Active ${getTimeAgo(lastActivity || Date.now())}` : "Tour Mode"}
            </p>
          </div>
        </div>
        {isAuthenticated ? (
          <Button
            variant="ghost"
            size="sm"
            className="w-full justify-start text-sidebar-foreground hover:bg-sidebar-accent/50"
            onClick={handleLogout}
          >
            <LogOut className="h-4 w-4 mr-2" />
            Log Out
          </Button>
        ) : (
          <div className="space-y-2">
            <Button
              variant="default"
              size="sm"
              className="w-full justify-center bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-600 hover:to-blue-700 text-white font-semibold"
              onClick={() => navigate('/auth')}
            >
              Login
            </Button>
            <Button
              variant="ghost"
              size="sm"
              className="w-full justify-center text-purple-400 hover:text-purple-300 hover:bg-purple-500/10 border border-purple-500/30 hover:border-purple-400/50"
              onClick={() => navigate('/auth?signup=true')}
            >
              Create Account
            </Button>
          </div>
        )}
      </div>
    </aside>
  )
}


