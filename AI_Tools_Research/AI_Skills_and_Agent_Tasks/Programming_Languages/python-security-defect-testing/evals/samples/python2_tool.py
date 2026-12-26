# Sample Python 2 file. It does not parse as Python 3, so the scanner reports it and says it was not fully scanned.
import urllib2      # EXPECT PY-OLD-03


def fetch(url):
    print "reading", url
    return urllib2.urlopen(url).read()
