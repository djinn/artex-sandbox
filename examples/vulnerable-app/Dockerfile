FROM python:3.12-alpine

WORKDIR /app
RUN pip install --no-cache-dir flask==3.1.2
COPY app.py ./
RUN mkdir -p files && printf 'demo notes\n' > files/notes.txt

EXPOSE 8099
CMD ["python3", "app.py"]
