"""
AWS Lambda function for S3 data ingestion
Triggered when new files are uploaded to S3 bucket
"""
import json
import boto3
import os
from datetime import datetime

s3 = boto3.client('s3')
sqs = boto3.client('sqs')

# Environment variables
QUEUE_URL = os.environ.get('SQS_QUEUE_URL')
API_ENDPOINT = os.environ.get('API_ENDPOINT')


def lambda_handler(event, context):
    """
    Lambda handler for S3 file upload events
    
    Args:
        event: S3 event notification
        context: Lambda context
        
    Returns:
        Response dict
    """
    print(f"Received event: {json.dumps(event)}")
    
    try:
        # Process each record
        for record in event['Records']:
            # Get bucket and key
            bucket = record['s3']['bucket']['name']
            key = record['s3']['object']['key']
            
            print(f"Processing file: s3://{bucket}/{key}")
            
            # Check file type
            if key.endswith(('.csv', '.json', '.pcap')):
                # Send message to SQS for processing
                message = {
                    'bucket': bucket,
                    'key': key,
                    'timestamp': datetime.utcnow().isoformat(),
                    'event_type': 'data_ingestion',
                }
                
                if QUEUE_URL:
                    sqs.send_message(
                        QueueUrl=QUEUE_URL,
                        MessageBody=json.dumps(message)
                    )
                    print(f"Sent message to SQS: {message}")
                
                # Optional: Trigger API endpoint
                # import requests
                # requests.post(f"{API_ENDPOINT}/api/ingest", json=message)
            
            else:
                print(f"Skipping unsupported file type: {key}")
        
        return {
            'statusCode': 200,
            'body': json.dumps({
                'message': f'Processed {len(event["Records"])} records',
                'timestamp': datetime.utcnow().isoformat(),
            })
        }
    
    except Exception as e:
        print(f"Error processing event: {e}")
        return {
            'statusCode': 500,
            'body': json.dumps({
                'error': str(e),
                'timestamp': datetime.utcnow().isoformat(),
            })
        }

