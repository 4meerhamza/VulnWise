import os

def export(kind):
    command = "make-report --format " + kind
    os.system(command)  # EXPECT: cmdi
