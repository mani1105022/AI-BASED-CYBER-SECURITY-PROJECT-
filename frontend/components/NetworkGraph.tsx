'use client'

import { useEffect, useRef } from 'react'

export default function NetworkGraph() {
  const canvasRef = useRef<HTMLCanvasElement>(null)

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return

    const ctx = canvas.getContext('2d')
    if (!ctx) return

    // Simple network visualization
    const nodes = [
      { x: 150, y: 150, label: 'Gateway', type: 'gateway' },
      { x: 300, y: 100, label: 'Server 1', type: 'server' },
      { x: 300, y: 200, label: 'Server 2', type: 'server' },
      { x: 450, y: 150, label: 'Database', type: 'database' },
    ]

    const connections = [
      [0, 1],
      [0, 2],
      [1, 3],
      [2, 3],
    ]

    function draw() {
      ctx!.clearRect(0, 0, canvas!.width, canvas!.height)

      // Draw connections
      ctx!.strokeStyle = 'rgba(0, 217, 255, 0.3)'
      ctx!.lineWidth = 2
      connections.forEach(([from, to]) => {
        ctx!.beginPath()
        ctx!.moveTo(nodes[from].x, nodes[from].y)
        ctx!.lineTo(nodes[to].x, nodes[to].y)
        ctx!.stroke()
      })

      // Draw nodes
      nodes.forEach((node) => {
        // Node circle
        ctx!.fillStyle = '#0a0e27'
        ctx!.beginPath()
        ctx!.arc(node.x, node.y, 20, 0, Math.PI * 2)
        ctx!.fill()
        
        // Node border
        ctx!.strokeStyle = node.type === 'gateway' ? '#00ff41' : '#00d9ff'
        ctx!.lineWidth = 2
        ctx!.stroke()

        // Label
        ctx!.fillStyle = '#ffffff'
        ctx!.font = '12px Inter'
        ctx!.textAlign = 'center'
        ctx!.fillText(node.label, node.x, node.y + 35)
      })
    }

    draw()
  }, [])

  return (
    <div className="h-80 flex items-center justify-center">
      <canvas 
        ref={canvasRef} 
        width={600} 
        height={320}
        className="max-w-full"
      />
    </div>
  )
}

