# Deployment Strategy - Real-time PII Defense

I will place the PII detector at the **API Gateway / Ingress layer**. 
Reason: this is where all data enters or leaves, so we can catch leaks early before they hit logs or services.

### How it works
Each request/response goes through the gateway.
The detector checks for PII using regex rules.
If PII is found, it gets masked before storing or forwarding.
I also mark a flag ("is_pii") for monitoring.

### Options
**Sidecar container**: runs next to services, scrubs logs in real time. 
**Gateway plugin**: built into NGINX/Envoy/Kong, very low latency. 
**DaemonSet**: in Kubernetes, every node has the filter running.

### Why this makes sense
**Fast** (regex is quick, no big ML overhead). 
**Scalable** (add more containers if traffic grows). 
**Easy** (no need to change every microservice, just add at the edge). 
**Cheap** (simple Python service or plugin, no big infra changes).

### Future ideas
Use NER for unstructured text. 
Dashboard + alerts for suspicious PII leaks.
