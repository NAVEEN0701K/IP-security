from setuptools import setup, find_packages

setup(
    name="ipsec_web",
    version="0.1",
    packages=find_packages(),
    install_requires=[
        'flask==2.0.1',
        'pycryptodome==3.11.0',
        'cryptography==36.0.0',
        'werkzeug==2.0.1',
    ],
    python_requires='>=3.6',
)
