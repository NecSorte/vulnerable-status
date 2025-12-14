# WARNING: THIS APP IS VULNERABLE BY DESIGN. DO NOT DEPLOY IN PRODUCTION.


1. Launch a Virtual Machine in the cloud provider of your choice. 
2. SSH into that session and:
```
nano install-null404-down-detector.sh
```

3. Paste in contents of install-null404-down-detector.sh
chmod +x install-null404-down-detector.sh
sudo ./install-null404-down-detector.sh

4. Hit http://<instance-ip>/ in a browser, or `curl "http://<instance-ip>/?target=null404.org&mode=curl&raw=1"`

