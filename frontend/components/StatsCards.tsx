'use client'

import { useEffect, useState } from 'react'
import { Activity, Shield, AlertTriangle, TrendingUp } from 'lucide-react'
import { getDashboardStats } from '@/lib/api'

export default function StatsCards() {
  const [stats, setStats] = useState({
    total_packets_analyzed: 0,
    threats_detected: 0,
    threats_blocked: 0,
    detection_rate: 0,
  })

  useEffect(() => {
    getDashboardStats()
      .then((res) => setStats(res.data))
      .catch((err) => console.error('Error fetching stats:', err))
  }, [])

  const cards = [
    {
      title: 'Packets Analyzed',
      value: stats.total_packets_analyzed.toLocaleString(),
      icon: Activity,
      color: 'cyber-blue',
      trend: '+12.5%',
    },
    {
      title: 'Threats Detected',
      value: stats.threats_detected.toLocaleString(),
      icon: AlertTriangle,
      color: 'cyber-yellow',
      trend: '-8.3%',
    },
    {
      title: 'Threats Blocked',
      value: stats.threats_blocked.toLocaleString(),
      icon: Shield,
      color: 'cyber-green',
      trend: '+5.2%',
    },
    {
      title: 'Detection Rate',
      value: `${(stats.detection_rate * 100).toFixed(1)}%`,
      icon: TrendingUp,
      color: 'cyber-purple',
      trend: '+0.5%',
    },
  ]

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
      {cards.map((card) => (
        <div key={card.title} className="cyber-card group hover:scale-105 transition-transform">
          <div className="flex items-start justify-between">
            <div>
              <p className="text-sm text-gray-400 mb-1">{card.title}</p>
              <h3 className="text-3xl font-bold mb-2">{card.value}</h3>
              <p className={`text-sm ${card.trend.startsWith('+') ? 'text-green-400' : 'text-red-400'}`}>
                {card.trend} vs last week
              </p>
            </div>
            <card.icon className={`w-10 h-10 text-${card.color} opacity-50 group-hover:opacity-100 transition-opacity`} />
          </div>
        </div>
      ))}
    </div>
  )
}

