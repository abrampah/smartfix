"""Puts the before and after attack maps side by side in one picture, for the video demo."""
import sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.image as mpimg

prefix = sys.argv[1] if len(sys.argv) > 1 else "maps/demo"
before, after = mpimg.imread(prefix + "_before.png"), mpimg.imread(prefix + "_after.png")
fig, axes = plt.subplots(1, 2, figsize=(20, 10 * max(before.shape[0] / before.shape[1], after.shape[0] / after.shape[1])), dpi=110)
for ax, img in zip(axes, (before, after)):
    ax.imshow(img)
    ax.axis("off")
fig.subplots_adjust(left=0.005, right=0.995, top=0.995, bottom=0.005, wspace=0.01)
fig.savefig(prefix + "_both.png", facecolor="white")
print("saved " + prefix + "_both.png")
