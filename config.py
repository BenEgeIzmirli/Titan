# Often hosts limit the rate at which you can try logging in to
# the server. The Bruter class will attempt to optimize this value
# automatically. The default ratelimiting waiting period is set
# to 1 second, but if you have a better guess for the ratelimiting
# wait period, set this value to your better guess. For instance,
# if you know that each login attempt blocks you from attempting
# another login for 10 seconds, set this value to 10 ; or, if you
# know that the server does not rate-limit at all, set it to 0.
DEFAULT_WAIT_BW_LOGINS = 1

# Each host will try to find the optimal rate at which to brute-
# force password attempmts. This variable represents the largest
# time, in seconds, that you find acceptable between login attempts.
MAX_WAIT_BW_LOGINS = 3

# Each type of host has a frequency of appearing in a set of
# random IPs. For instance, for FTP hosts, approximately
# one in every 250 randomly generated IP addresses has an
# open FTP port.
ALIVE_RATIO = 250

# Not every open port necessarily has an application listening
# on it. For instance, with FTP ports, approximately every other
# open FTP port does not respond to connections.
APPLICATION_LISTENING_RATIO = 2

MAX_NUM_THREADS = 1024
