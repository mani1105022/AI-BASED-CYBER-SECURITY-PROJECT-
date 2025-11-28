# Deployment Guide

## Prerequisites

- Docker and Docker Compose
- Kubernetes cluster (AWS EKS recommended)
- AWS Account with Bedrock access
- Python 3.11+
- Node.js 18+
- Terraform (for infrastructure provisioning)

## Local Development Setup

### 1. Clone Repository

```bash
git clone https://github.com/your-org/ai-cybersec-agent.git
cd ai-cybersec-agent
```

### 2. Configure Environment

```bash
cp .env.example .env
```

Edit `.env` with your credentials:
```bash
# AWS
AWS_REGION=us-east-1
AWS_ACCESS_KEY_ID=your_key
AWS_SECRET_ACCESS_KEY=your_secret
AWS_BEDROCK_MODEL=anthropic.claude-3-sonnet-20240229-v1:0

# Databases
POSTGRES_PASSWORD=your_secure_password
NEO4J_PASSWORD=your_neo4j_password

# API Keys
PINECONE_API_KEY=your_pinecone_key
RETELL_API_KEY=your_retell_key

# Security
API_SECRET_KEY=your_jwt_secret_256_bits
```

### 3. Start Services with Docker Compose

```bash
docker-compose up -d
```

This starts:
- PostgreSQL (port 5432)
- Redis (port 6379)
- Neo4j (ports 7474, 7687)
- MLflow (port 5000)
- Backend API (port 8000)
- Frontend (port 3000)

### 4. Initialize Database

```bash
cd backend
python -m alembic upgrade head
```

### 5. Train ML Models

```bash
cd ml/training
python train_watchdog.py
```

### 6. Access Applications

- Frontend: http://localhost:3000
- Backend API: http://localhost:8000/docs
- MLflow: http://localhost:5000
- Neo4j Browser: http://localhost:7474

## Production Deployment on AWS EKS

### Step 1: Provision Infrastructure with Terraform

```bash
cd infra/terraform

# Initialize Terraform
terraform init

# Plan deployment
terraform plan -out=tfplan

# Apply infrastructure
terraform apply tfplan
```

This creates:
- VPC and subnets
- EKS cluster with node groups
- S3 buckets for data and models
- Lambda functions
- Security groups
- IAM roles and policies

### Step 2: Configure kubectl

```bash
aws eks update-kubeconfig \
  --region us-east-1 \
  --name cybersec-threat-detection-cluster
```

### Step 3: Create Kubernetes Secrets

```bash
kubectl create secret generic cybersec-secrets \
  --from-literal=postgres_password=your_password \
  --from-literal=neo4j_password=your_password \
  --from-literal=aws_access_key_id=your_key \
  --from-literal=aws_secret_access_key=your_secret \
  --from-literal=pinecone_api_key=your_key \
  --from-literal=retell_api_key=your_key
```

### Step 4: Deploy ConfigMap

```bash
kubectl apply -f infra/kubernetes/configmap.yaml
```

### Step 5: Deploy Databases

```bash
# PostgreSQL
kubectl apply -f infra/kubernetes/postgres.yaml

# Redis
kubectl apply -f infra/kubernetes/redis.yaml

# Neo4j
kubectl apply -f infra/kubernetes/neo4j.yaml
```

### Step 6: Build and Push Docker Images

```bash
# Build backend
docker build -f infra/docker/Dockerfile.backend -t your-registry/cybersec-backend:latest .
docker push your-registry/cybersec-backend:latest

# Build frontend
docker build -f infra/docker/Dockerfile.frontend -t your-registry/cybersec-frontend:latest .
docker push your-registry/cybersec-frontend:latest
```

### Step 7: Deploy Application

```bash
# Deploy backend
kubectl apply -f infra/kubernetes/deployment-backend.yaml

# Deploy frontend
kubectl apply -f infra/kubernetes/deployment-frontend.yaml
```

### Step 8: Verify Deployment

```bash
# Check pods
kubectl get pods

# Check services
kubectl get services

# View logs
kubectl logs -f deployment/cybersec-backend
```

### Step 9: Configure DNS

Get LoadBalancer URLs:
```bash
kubectl get service cybersec-backend-service
kubectl get service cybersec-frontend-service
```

Configure your DNS to point to these LoadBalancers.

### Step 10: Enable Auto-Scaling

```bash
# Horizontal Pod Autoscaler for backend
kubectl autoscale deployment cybersec-backend \
  --cpu-percent=70 \
  --min=3 \
  --max=10

# For frontend
kubectl autoscale deployment cybersec-frontend \
  --cpu-percent=60 \
  --min=2 \
  --max=5
```

## CI/CD Pipeline Setup (GitHub Actions)

Create `.github/workflows/deploy.yml`:

```yaml
name: Deploy to Production

on:
  push:
    branches: [main]

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - name: Run tests
        run: |
          cd backend
          pytest

  build-and-deploy:
    needs: test
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      
      - name: Configure AWS credentials
        uses: aws-actions/configure-aws-credentials@v2
        with:
          aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}
          aws-secret-access-key: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
          aws-region: us-east-1
      
      - name: Login to Amazon ECR
        uses: aws-actions/amazon-ecr-login@v1
      
      - name: Build and push images
        run: |
          docker build -f infra/docker/Dockerfile.backend -t $ECR_REGISTRY/backend:$GITHUB_SHA .
          docker push $ECR_REGISTRY/backend:$GITHUB_SHA
      
      - name: Update Kubernetes deployment
        run: |
          kubectl set image deployment/cybersec-backend \
            backend=$ECR_REGISTRY/backend:$GITHUB_SHA
```

## Monitoring Setup

### Install Prometheus and Grafana

```bash
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm install prometheus prometheus-community/kube-prometheus-stack
```

### Import Dashboards

Import pre-built dashboards from `docs/grafana_dashboards/`

## Backup Strategy

### Database Backups

```bash
# PostgreSQL daily backup
kubectl create cronjob postgres-backup \
  --image=postgres:15 \
  --schedule="0 2 * * *" \
  -- pg_dump > /backups/$(date +%Y%m%d).sql

# Neo4j backup
neo4j-admin dump --database=neo4j --to=/backups/neo4j-$(date +%Y%m%d).dump
```

### Model Backups

Models are automatically versioned in MLflow and backed up to S3.

## Disaster Recovery

### RTO (Recovery Time Objective): 1 hour
### RPO (Recovery Point Objective): 15 minutes

**Recovery Steps**:
1. Restore latest Terraform state
2. Recreate infrastructure
3. Restore database from backup
4. Deploy latest application version
5. Restore Neo4j graph data
6. Reload ML models from S3

## Scaling Guidelines

### Vertical Scaling
- Backend: Increase memory to 4Gi for heavy ML inference
- Database: Use larger RDS instances for > 1M threats/day

### Horizontal Scaling
- Backend: Scale to 10+ pods for > 100K packets/sec
- Frontend: Scale to 5+ pods for > 1000 concurrent users

## Security Hardening

1. **Enable Pod Security Policies**
   ```bash
   kubectl apply -f infra/kubernetes/pod-security-policy.yaml
   ```

2. **Network Policies**
   ```bash
   kubectl apply -f infra/kubernetes/network-policy.yaml
   ```

3. **Enable AWS GuardDuty**
4. **Configure AWS WAF** for API protection
5. **Enable CloudTrail** audit logging
6. **Rotate secrets** every 90 days

## Troubleshooting

### Backend not starting

```bash
# Check logs
kubectl logs deployment/cybersec-backend

# Common issues:
# - Database connection: Verify POSTGRES_HOST
# - AWS credentials: Check IAM permissions
# - Model files: Ensure models exist in S3
```

### High latency

```bash
# Check resource usage
kubectl top pods

# Scale up if needed
kubectl scale deployment cybersec-backend --replicas=5

# Check database performance
# Consider adding read replicas
```

### ML model accuracy degradation

```bash
# Retrain models with recent data
cd ml/training
python train_watchdog.py

# Compare metrics in MLflow
mlflow ui
```

## Maintenance

### Regular Tasks
- **Daily**: Check error logs
- **Weekly**: Review threat detection accuracy
- **Monthly**: Retrain ML models
- **Quarterly**: Security audit and penetration testing

### Updates
```bash
# Update backend
kubectl set image deployment/cybersec-backend backend=new-image:tag

# Rolling update (zero downtime)
kubectl rollout status deployment/cybersec-backend

# Rollback if needed
kubectl rollout undo deployment/cybersec-backend
```

## Support

For issues or questions:
- GitHub Issues: https://github.com/your-org/ai-cybersec-agent/issues
- Email: security-team@your-org.com
- Documentation: https://docs.your-org.com/cybersec

