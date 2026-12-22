import random
import string

def make_reset_token():
    letters = string.ascii_letters
    return "".join(random.choice(letters) for _ in range(20))  # EXPECT: random

def new_code():
    otp = str(random.randint(100000, 999999))  # EXPECT: random
    return otp
