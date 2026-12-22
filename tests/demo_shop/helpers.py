import random
import subprocess


def make_thumbnail(image, size):
    subprocess.run(f"convert uploads/{image} -resize {size} thumbs/{image}", shell=True)


def new_reset_token():
    return "".join(random.choice("abcdef0123456789") for _ in range(20))
