from setuptools import setup, find_packages

setup(
    name="websec",
    version="1.0.0",
    description="Web Vulnerability & Security Scanner",
    author="WebSec",
    license="MIT",
    packages=find_packages(),
    python_requires=">=3.10",
    install_requires=["requests>=2.31.0", "urllib3>=2.0.0"],
    entry_points={"console_scripts": ["websec=websec:main"]},
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Topic :: Security",
        "Environment :: Console",
    ],
)
