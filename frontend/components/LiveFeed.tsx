'use client'

import { useThreatStore } from '@/lib/store/threatStore'
import { AlertCircle, CheckCircle } from 'lucide-react'

export default function LiveFeed() {
  const threats = useThreatStore((state) => state.getRecentThreats(10))

  const getSeverityClass = (severity: string) => {
    switch (severity.toUpperCase()) {
      case 'CRITICAL': return 'status-critical'
      case 'HIGH': return 'status-high'
      case 'MEDIUM': return 'status-medium'
      case 'LOW': return 'status-low'
      default: return 'status-info'
    }
  }

  return (
    <div className="h-96 overflow-y-auto scrollbar-thin space-y-3">
      {threats.length === 0 ? (
        <div className="flex items-center justify-center h-full text-gray-500">
          <div className="text-center">
            <CheckCircle className="w-12 h-12 mx-auto mb-2 text-cyber-green" />
            <p>No threats detected</p>
            <p className="text-sm">System is secure</p>
          </div>
        </div>
      ) : (
        threats.map((threat, idx) => (
          <div key={idx} className="p-3 bg-cyber-darker/50 rounded-lg border border-cyber-blue/10 hover:border-cyber-blue/30 transition-colors">
            <div className="flex items-start justify-between mb-2">
              <div className="flex items-center gap-2">
                <AlertCircle className="w-4 h-4 text-cyber-yellow" />
                <span className="font-semibold">{threat.threat_type}</span>
              </div>
              <span className={`status-badge ${getSeverityClass(threat.severity)}`}>
                {threat.severity}
              </span>
            </div>
            <div className="text-sm text-gray-400 space-y-1">
              <div>
                <span className="text-gray-500">From:</span> {threat.src_ip}
              </div>
              <div>
                <span className="text-gray-500">To:</span> {threat.dst_ip}
              </div>
              <div className="flex items-center justify-between">
                <span>
                  <span className="text-gray-500">Confidence:</span> {(threat.confidence * 100).toFixed(1)}%
                </span>
                <span className="text-xs text-gray-500">
                  {new Date(threat.timestamp).toLocaleTimeString()}
                </span>
              </div>
            </div>
          </div>
        ))
      )}
    </div>
  )
}

