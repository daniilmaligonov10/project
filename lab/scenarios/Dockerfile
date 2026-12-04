FROM vulhub/tomcat:8.5.19

RUN cd /usr/local/tomcat/conf \
    && line=$(grep -n '<load-on-startup>1' web.xml | head -n 1 | cut -d: -f1) \
    && sed -i "${line}i\        <init-param><param-name>readonly</param-name><param-value>false</param-value></init-param>" web.xml
