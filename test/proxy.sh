#!/bin/bash

# Define the curl commands
commands=(
  "curl -s -o /dev/null -w \"%{http_code}\" -x http://WzSyuIhK:7vvFVTJu@127.0.0.1:40000 https://ipinfo.io"
  "curl -s -o /dev/null -w \"%{http_code}\" -x http://WzSyuIhK:7vvFVTJu@127.0.0.1:40000 http://ipinfo.io"
  "curl -s -o /dev/null -w \"%{http_code}\" -x socks5://WzSyuIhK:7vvFVTJu@127.0.0.1:50000 http://ipinfo.io"
  "curl -s -o /dev/null -w \"%{http_code}\" -x socks5://WzSyuIhK:7vvFVTJu@127.0.0.1:50000 https://ipinfo.io"
)

# Loop through each command
for cmd in "${commands[@]}"; do
  # Execute the command and capture the HTTP status code
  status_code=$(eval $cmd)

  # Check if the status code is 200
  if [ "$status_code" -eq 200 ]; then
    echo "Request successful: $cmd"
  else
    echo "Request failed with status code $status_code: $cmd"
  fi
done
