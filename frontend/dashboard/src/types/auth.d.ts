// TypeScript declarations for auth context
export interface User {
  id: string;
  email?: string;
  user_metadata?: {
    full_name?: string;
    [key: string]: any;
  };
  [key: string]: any;
}

export interface AuthContextType {
  user: User | null;
  session: any;
  loading: boolean;
  signUp: (email: string, password: string, fullName?: string) => Promise<any>;
  login: (email: string, password: string) => Promise<any>;
  signOut: () => Promise<any>;
  resetPassword: (email: string) => Promise<any>;
  isAuthenticated: boolean;
  userRole: string;
  userFullName: string;
  lastActivity: number;
  updateLastActivity: () => void;
}