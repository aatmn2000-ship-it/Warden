.PHONY: run test docker

run:
	python -m warden.app

test:
	python -m unittest discover -s tests -v

docker:
	docker compose up --build
