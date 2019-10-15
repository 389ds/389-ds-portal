#!BuildTag: 389-ds-portal
FROM opensuse/leap:15.1
MAINTAINER wbrown@suse.de

EXPOSE 8080

RUN zypper ar http://download.opensuse.org/update/leap/15.1/oss/ u && \
    zypper ar http://download.opensuse.org/distribution/leap/15.1/repo/oss/ m && \
    zypper ar http://download.opensuse.org/repositories/network:ldap/openSUSE_Leap_15.1/ "network:ldap" && \
    zypper mr -p 97 "network:ldap" && \
    zypper --gpg-auto-import-keys ref

RUN zypper in -y python3-Flask python3-cryptography python3-ldap python3-lib389 python3-pip python3-devel apache2 apache2-devel gcc && \
	pip3 install mod_wsgi

ADD ./ /home/flask
WORKDIR /home/flask

VOLUME /data

# HEALTHCHECK

#  How do we avoid user/group?
CMD mod_wsgi-express start-server --user wwwrun --group wwwrun --port 8080 --url-alias /static /home/flask/static entry.wsgi


