
SEVERITY_MAP = {
    "Normal": "None",
    "Analysis": "Low",
    "Fuzzers": "Medium",
    "Reconnaissance": "Medium",
    "DoS": "High",
    "Generic": "High",
    "Exploits": "High",
    "Shellcode": "High",
    "Backdoor": "Critical",
    "Worms": "Critical"
}


RECOMMENDATIONS = {

    "Normal": [
        "No attack-specific action required.",
        "Continue routine network monitoring."
    ],

    "Analysis": [
        "Review the source and destination of the activity.",
        "Check whether the observed behaviour is authorized.",
        "Monitor for repeated suspicious connections."
    ],

    "Fuzzers": [
        "Inspect unusual malformed or unexpected traffic.",
        "Review application and server error logs.",
        "Validate input handling and protocol parsing."
    ],

    "Reconnaissance": [
        "Investigate the source IP address.",
        "Review connection attempts to multiple ports.",
        "Check for repeated scanning activity.",
        "Apply appropriate network segmentation and access controls."
    ],

    "DoS": [
        "Inspect traffic volume and affected services.",
        "Review firewall and network monitoring logs.",
        "Apply rate limiting where appropriate.",
        "Consider upstream DDoS protection if the activity is confirmed."
    ],

    "Generic": [
        "Inspect the affected connection and related logs.",
        "Correlate the activity with other security events.",
        "Investigate unusual traffic patterns."
    ],

    "Exploits": [
        "Identify the affected application or service.",
        "Review application and system logs.",
        "Apply relevant security patches.",
        "Restrict unnecessary service exposure."
    ],

    "Shellcode": [
        "Investigate the affected endpoint.",
        "Review endpoint detection and antivirus alerts.",
        "Check for suspicious process execution.",
        "Isolate the endpoint if compromise is confirmed."
    ],

    "Backdoor": [
        "Investigate the affected host immediately.",
        "Review unauthorized remote access and persistence.",
        "Check authentication and endpoint security logs.",
        "Isolate the affected system if compromise is confirmed."
    ],

    "Worms": [
        "Investigate possible lateral movement.",
        "Review connections between internal hosts.",
        "Check endpoint security alerts.",
        "Consider isolating confirmed infected systems."
    ]
}


def assess_threat(category):

    severity = SEVERITY_MAP.get(
        category,
        "Medium"
    )

    recommendations = RECOMMENDATIONS.get(
        category,
        [
            "Investigate the suspicious traffic.",
            "Review related security logs."
        ]
    )

    return {
        "severity": severity,
        "recommendations": recommendations
    }

def confidence_level(confidence):

    if confidence >= 0.90:
        return "High"

    elif confidence >= 0.70:
        return "Moderate"

    elif confidence >= 0.50:
        return "Low"

    return "Very Low"

PCAP_RECOMMENDATIONS = {
    "Multiple destination ports": [
        "Investigate the source host.",
        "Check whether port scanning is authorized.",
        "Review firewall connection logs."
    ],

    "High SYN-only packet count": [
        "Review SYN and SYN-ACK traffic.",
        "Investigate possible connection exhaustion.",
        "Consider SYN rate limiting if the activity is confirmed."
    ],

    "High ICMP packet count": [
        "Review ICMP traffic volume.",
        "Check for unusual repeated requests.",
        "Apply appropriate ICMP filtering if necessary."
    ],

    "High UDP packet count": [
        "Identify the destination service.",
        "Inspect traffic volume and packet distribution.",
        "Check whether the traffic is expected."
    ]
}


def pcap_recommendations(indicator):

    return PCAP_RECOMMENDATIONS.get(
        indicator,
        ["Investigate the activity and correlate it with other logs."]
    )