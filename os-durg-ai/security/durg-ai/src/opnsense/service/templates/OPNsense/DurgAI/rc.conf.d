{% if helpers.exists('OPNsense.durgai.general.enabled') and OPNsense.durgai.general.enabled == '1' %}
durgai_enable="YES"
{% else %}
durgai_enable="NO"
{% endif %}
