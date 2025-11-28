'use client'

import { useEffect, useState } from 'react'
import { Shield, Activity, AlertTriangle, Eye, Network, Zap } from 'lucide-react'
import ThreatTimeline from '@/components/ThreatTimeline'
import ThreatDistribution from '@/components/ThreatDistribution'
import NetworkGraph from '@/components/NetworkGraph'
import LiveFeed from '@/components/LiveFeed'
import StatsCards from '@/components/StatsCards'
import ChatWidget from '@/components/ChatWidget'
import Header from '@/components/Header'
import { useWebSocket } from '@/lib/hooks/useWebSocket'
import { useThreatStore } from '@/lib/store/threatStore'

export default function HomePage() {
  const { isConnected, lastMessage } = useWebSocket()
  const addThreat = useThreatStore((state) => state.addThreat)

  useEffect(() => {
    if (lastMessage) {
      // Handle incoming WebSocket message
      if (lastMessage.type === 'threat_event') {
        addThreat(lastMessage.event)
      }
    }
  }, [lastMessage, addThreat])

  return (
    <div className="min-h-screen cyber-grid">
      <Header />
      
      <main className="container mx-auto px-4 py-6 space-y-6">
        {/* Connection Status */}
        <div className="flex items-center gap-2 text-sm">
          <div className={`w-2 h-2 rounded-full ${isConnected ? 'bg-cyber-green animate-pulse-glow' : 'bg-red-500'}`} />
          <span className="text-gray-400">
            {isConnected ? 'Real-time monitoring active' : 'Connecting...'}
          </span>
        </div>

        {/* Stats Cards */}
        <StatsCards />

        {/* Main Dashboard Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Threat Timeline - Large */}
          <div className="lg:col-span-2 cyber-card">
            <h2 className="text-xl font-bold mb-4 flex items-center gap-2">
              <Activity className="w-5 h-5 text-cyber-blue" />
              Threat Activity Timeline
            </h2>
            <ThreatTimeline />
          </div>

          {/* Threat Distribution */}
          <div className="cyber-card">
            <h2 className="text-xl font-bold mb-4 flex items-center gap-2">
              <AlertTriangle className="w-5 h-5 text-cyber-yellow" />
              Threat Distribution
            </h2>
            <ThreatDistribution />
          </div>
        </div>

        {/* Live Feed and Network Graph */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Live Threat Feed */}
          <div className="cyber-card">
            <h2 className="text-xl font-bold mb-4 flex items-center gap-2">
              <Zap className="w-5 h-5 text-cyber-green" />
              Live Threat Feed
            </h2>
            <LiveFeed />
          </div>

          {/* Network Graph */}
          <div className="cyber-card">
            <h2 className="text-xl font-bold mb-4 flex items-center gap-2">
              <Network className="w-5 h-5 text-cyber-purple" />
              Network Topology
            </h2>
            <NetworkGraph />
          </div>
        </div>

        {/* System Information */}
        <div className="cyber-card">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <Shield className="w-6 h-6 text-cyber-blue" />
              <div>
                <h3 className="font-semibold">Watchdog AI Protection</h3>
                <p className="text-sm text-gray-400">
                  Ensemble ML model with Bedrock LLM reasoning
                </p>
              </div>
            </div>
            <div className="text-right">
              <div className="text-sm text-gray-400">Detection Accuracy</div>
              <div className="text-2xl font-bold text-cyber-green">98.5%</div>
            </div>
          </div>
        </div>
      </main>

      {/* Chat Widget - Fixed Bottom Right */}
      <ChatWidget />

      {/* Scan Line Effect */}
      <div className="scan-line" />
    </div>
  )
}

