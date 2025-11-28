"""
AWS Lambda function for automated threat response
Blocks IPs in security groups, sends alerts
"""
import json
import boto3
import os
from datetime import datetime

ec2 = boto3.client('ec2')
sns = boto3.client('sns')
ses = boto3.client('ses')

# Environment variables
SECURITY_GROUP_ID = os.environ.get('SECURITY_GROUP_ID')
SNS_TOPIC_ARN = os.environ.get('SNS_TOPIC_ARN')
ALERT_EMAIL = os.environ.get('ALERT_EMAIL')


def lambda_handler(event, context):
    """
    Lambda handler for threat response actions
    
    Args:
        event: Threat event data
        context: Lambda context
        
    Returns:
        Response dict
    """
    print(f"Received threat event: {json.dumps(event)}")
    
    try:
        # Parse threat data
        threat_data = json.loads(event['body']) if 'body' in event else event
        
        threat_type = threat_data.get('threat_type')
        severity = threat_data.get('severity')
        src_ip = threat_data.get('src_ip')
        confidence = threat_data.get('confidence', 0)
        
        actions_taken = []
        
        # High confidence threats - automatic blocking
        if confidence >= 0.9:
            # Block IP in security group
            if src_ip and SECURITY_GROUP_ID:
                response = ec2.authorize_security_group_ingress(
                    GroupId=SECURITY_GROUP_ID,
                    IpPermissions=[
                        {
                            'IpProtocol': '-1',  # All protocols
                            'FromPort': -1,
                            'ToPort': -1,
                            'IpRanges': [
                                {
                                    'CidrIp': f"{src_ip}/32",
                                    'Description': f"Blocked by threat detection: {threat_type}"
                                }
                            ]
                        }
                    ]
                )
                actions_taken.append(f"Blocked IP {src_ip} in Security Group")
                print(f"Blocked IP: {src_ip}")
        
        # Send alert
        alert_message = f"""
        SECURITY ALERT
        
        Threat Type: {threat_type}
        Severity: {severity}
        Source IP: {src_ip}
        Confidence: {confidence:.2%}
        Time: {datetime.utcnow().isoformat()}
        
        Actions Taken:
        {chr(10).join('- ' + action for action in actions_taken) if actions_taken else '- None (requires manual review)'}
        """
        
        # Send SNS notification
        if SNS_TOPIC_ARN:
            sns.publish(
                TopicArn=SNS_TOPIC_ARN,
                Subject=f"[{severity}] Threat Detected: {threat_type}",
                Message=alert_message
            )
            actions_taken.append("Sent SNS notification")
        
        # Send email alert
        if ALERT_EMAIL:
            ses.send_email(
                Source=ALERT_EMAIL,
                Destination={'ToAddresses': [ALERT_EMAIL]},
                Message={
                    'Subject': {'Data': f"[{severity}] Threat Detected: {threat_type}"},
                    'Body': {'Text': {'Data': alert_message}}
                }
            )
            actions_taken.append("Sent email alert")
        
        return {
            'statusCode': 200,
            'body': json.dumps({
                'message': 'Threat response completed',
                'actions_taken': actions_taken,
                'timestamp': datetime.utcnow().isoformat(),
            })
        }
    
    except Exception as e:
        print(f"Error executing threat response: {e}")
        return {
            'statusCode': 500,
            'body': json.dumps({
                'error': str(e),
                'timestamp': datetime.utcnow().isoformat(),
            })
        }

