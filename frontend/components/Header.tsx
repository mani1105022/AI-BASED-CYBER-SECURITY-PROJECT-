'use client'

import { Shield, Bell, Settings, User } from 'lucide-react'

export default function Header() {
  return (
    <header className="border-b border-cyber-blue/20 bg-cyber-dark/50 backdrop-blur-md sticky top-0 z-50">
      <div className="container mx-auto px-4">
        <div className="flex items-center justify-between h-16">
          {/* Logo */}
          <div className="flex items-center gap-3">
            <Shield className="w-8 h-8 text-cyber-blue" />
            <div>
              <h1 className="text-xl font-bold text-cyber-blue">
                Cyber<span className="text-cyber-green">Shield</span>
              </h1>
              <p className="text-xs text-gray-400">AI Threat Detection</p>
            </div>
          </div>

          {/* Navigation */}
          <nav className="hidden md:flex items-center gap-6">
            <a href="/" className="text-sm hover:text-cyber-blue transition-colors">
              Dashboard
            </a>
            <a href="/threats" className="text-sm hover:text-cyber-blue transition-colors">
              Threats
            </a>
            <a href="/network" className="text-sm hover:text-cyber-blue transition-colors">
              Network
            </a>
            <a href="/analytics" className="text-sm hover:text-cyber-blue transition-colors">
              Analytics
            </a>
          </nav>

          {/* Actions */}
          <div className="flex items-center gap-4">
            <button className="relative p-2 hover:bg-cyber-blue/10 rounded-lg transition-colors">
              <Bell className="w-5 h-5" />
              <span className="absolute top-1 right-1 w-2 h-2 bg-cyber-pink rounded-full" />
            </button>
            <button className="p-2 hover:bg-cyber-blue/10 rounded-lg transition-colors">
              <Settings className="w-5 h-5" />
            </button>
            <button className="p-2 hover:bg-cyber-blue/10 rounded-lg transition-colors">
              <User className="w-5 h-5" />
            </button>
          </div>
        </div>
      </div>
    </header>
  )
}

