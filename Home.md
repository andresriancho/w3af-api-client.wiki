Welcome to the w3af-api-client wiki!

This is an Example of the CI process using w3af API usng Bamboo 

```python
from __future__ import division
from w3af_api_client import Connection, Scan, finding
import time
import json
import requests
# Connect to the W3AF REST API and get it's version
conn = Connection('http://admin:secret@127.0.0.1:5000/')
print 'Scanning W3AF version: {}'.format(str(conn.get_version().get('version')).strip())
# Define the target and configuration
target_urls = ['http://testpage.com']
scan_profile = file('/home/user/.w3af/profiles/OWASP_TOP10.pw3af').read()

scan = Scan(conn)
scan.start(scan_profile, target_urls)

time.sleep(5)
print 'scan ID: %s' % scan.scan_id
#Print the status of the scan
print str(scan.status)
#wait until the scan finish 
while json.loads(json.dumps(scan.get_status(), indent=4))['status'] == 'Running':
    for key in json.loads(json.dumps(scan.get_status(), indent=4)):
        if key == 'status':
            if json.loads(json.dumps(scan.get_status(), indent=4))[key] == 'Running':
                print 'Scan Start upon {} -> Status {}'.format((time.ctime()),
                                                           str(json.loads(json.dumps(scan.get_status(), indent=4))[key]))
                time.sleep(5)
                continue
            else:
                print 'Scan Complete at % {} Status {}'.format((time.ctime(),
                                                                str(json.loads(json.dumps(scan.get_status(), indent=4))[key])))
                break
# Wait some time for the findings etc
print '[*] Getting Urls\n'
for url in scan.get_urls():
    print '[*] Url {} '.format(url)
print '\n'

print '[*] Getting Logs\n'
scan.get_log()
time.sleep(3)
print '[*] Getting Findings\n'
time.sleep(3)
#Get num of findings and show a brief report retrieving only a few key from the dictionary that is return afterwards #the api client request
for x in range(len(scan.get_findings())):
    req = requests.get('http://' + 'admin:secret@' + '127.0.0.1:5000/scans/{1}/kb/{0}'.format(x, scan.scan_id))
    info_json = json.loads(str(req.text).decode(encoding='utf-8'))
    #print dict(info_json).keys()
    for key in info_json:
        if key == 'id':
            print 'id: {}'.format(info_json['id'])
        elif key == 'vulndb_id':
            print 'vulndb_id: {}'.format(info_json['vulndb_id'])
        elif key == 'long_description':
            print 'long_description: {}'.format(info_json['long_description'])
        elif key == 'fix_guidance':
            print 'fix_guidance: {}'.format(info_json['fix_guidance'])
        elif key == 'severity':
            print 'severity: {}'.format(info_json['severity'])
        elif key == 'uniq_id':
            print 'uniq_id: {}'.format(info_json['uniq_id'])
        elif key == 'var':
            print 'var: {}'.format(info_json['var'])
        elif key == 'plugin_name':
            print 'plugin_name: {}'.format(info_json['plugin_name'])
        elif key == 'attributes':
            print 'attributes: {}'.format(info_json['attributes'])
        elif key == 'desc':
            print 'desc: {}'.format(info_json['desc'])
        elif key == 'name':
            print 'name: {}'.format(info_json['name'])
        elif key == 'url':
            print 'url: {}'.format(info_json['url'])
        elif key == 'highlight':
            print 'highlight: {}'.format(info_json['highlight'])
            print '\n'

time.sleep(5)
scan.cleanup()
```