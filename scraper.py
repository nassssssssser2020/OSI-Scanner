
import requests
from bs4 import BeautifulSoup

# 1. جلب الصفحة
url = 'https://www.google.com'
response = requests.get(url)

# 2. تحليل المحتوى
soup = BeautifulSoup(response.text, 'html.parser')

# 3. استخراج عنصر معين (مثلاً عنوان الصفحة)
print(soup.title.text)
