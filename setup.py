import re

from setuptools import find_packages, setup

with open("requirements.txt") as f:
    install_requires = [line.strip() for line in f if line.strip() and not line.startswith("#")]

# read __version__ from van_sales/__init__.py without importing the package
with open("van_sales/__init__.py") as f:
    version = re.search(r"__version__\s*=\s*[\"']([^\"']+)[\"']", f.read()).group(1)

setup(
    name="van_sales",
    version=version,
    description="Backend API for the Van Sales Flutter app (ERPNext v14 / v15 / v16)",
    author="VKR",
    author_email="admin@example.com",
    packages=find_packages(),
    zip_safe=False,
    include_package_data=True,
    install_requires=install_requires,
)
